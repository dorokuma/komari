package oauth

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	logger "github.com/komari-monitor/komari/utils/log"
	"sync"
	"time"

	"github.com/komari-monitor/komari/database"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/internal/config"
	"github.com/komari-monitor/komari/web/oauth/factory"
)

var (
	currentProvider factory.IOidcProvider
	mu              = sync.Mutex{}
	once            = sync.Once{}
)

const (
	removedCloudflareAccessProvider = "CloudflareAccess"
	StateTTL                        = 5 * time.Minute
	maxPendingOAuthNonces           = 4096
)

// StateMatchPolicy may be implemented by an OIDC provider whose upstream relay
// rewrites or drops the OAuth state query parameter. Only providers that
// explicitly opt in via configuration may bypass strict query-state equality.
type StateMatchPolicy interface {
	AllowStateMismatch() bool
}

type pendingStateEntry struct {
	providerName string
	expiresAt    time.Time
}

type pendingBindEntry struct {
	userUUID  string
	expiresAt time.Time
}

var (
	stateStoreMu  sync.Mutex
	pendingStates = make(map[string]pendingStateEntry)
	pendingBinds  = make(map[string]pendingBindEntry)
)

// IssueStateNonce records a single-use server-issued OAuth state bound to a
// specific provider for StateTTL.
func IssueStateNonce(state, providerName string) {
	if state == "" || providerName == "" {
		return
	}
	now := time.Now()
	stateStoreMu.Lock()
	defer stateStoreMu.Unlock()
	prunePendingStatesLocked(now)
	pendingStates[state] = pendingStateEntry{
		providerName: providerName,
		expiresAt:    now.Add(StateTTL),
	}
}

// ConsumeStateNonce validates and consumes a previously issued OAuth state.
func ConsumeStateNonce(state, providerName string) bool {
	if state == "" || providerName == "" {
		return false
	}
	now := time.Now()
	stateStoreMu.Lock()
	defer stateStoreMu.Unlock()
	prunePendingStatesLocked(now)
	entry, ok := pendingStates[state]
	if !ok {
		return false
	}
	delete(pendingStates, state)
	return entry.providerName == providerName && !now.After(entry.expiresAt)
}

// IssueBindNonce creates a high-entropy, single-use binding nonce bound to
// userUUID for StateTTL.
func IssueBindNonce(userUUID string) (string, error) {
	if userUUID == "" {
		return "", fmt.Errorf("empty user UUID")
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	nonce := hex.EncodeToString(buf)
	now := time.Now()
	stateStoreMu.Lock()
	defer stateStoreMu.Unlock()
	prunePendingBindsLocked(now)
	pendingBinds[nonce] = pendingBindEntry{
		userUUID:  userUUID,
		expiresAt: now.Add(StateTTL),
	}
	return nonce, nil
}

// ConsumeBindNonce validates and consumes a single-use binding nonce, returning
// the bound user UUID.
func ConsumeBindNonce(nonce string) (string, bool) {
	if nonce == "" {
		return "", false
	}
	now := time.Now()
	stateStoreMu.Lock()
	defer stateStoreMu.Unlock()
	prunePendingBindsLocked(now)
	entry, ok := pendingBinds[nonce]
	if !ok {
		return "", false
	}
	delete(pendingBinds, nonce)
	if now.After(entry.expiresAt) {
		return "", false
	}
	return entry.userUUID, true
}

func prunePendingStatesLocked(now time.Time) {
	for k, v := range pendingStates {
		if now.After(v.expiresAt) {
			delete(pendingStates, k)
		}
	}
	for len(pendingStates) >= maxPendingOAuthNonces {
		var oldestKey string
		var oldest time.Time
		for k, v := range pendingStates {
			if oldestKey == "" || v.expiresAt.Before(oldest) {
				oldestKey, oldest = k, v.expiresAt
			}
		}
		if oldestKey == "" {
			break
		}
		delete(pendingStates, oldestKey)
	}
}

func prunePendingBindsLocked(now time.Time) {
	for k, v := range pendingBinds {
		if now.After(v.expiresAt) {
			delete(pendingBinds, k)
		}
	}
	for len(pendingBinds) >= maxPendingOAuthNonces {
		var oldestKey string
		var oldest time.Time
		for k, v := range pendingBinds {
			if oldestKey == "" || v.expiresAt.Before(oldest) {
				oldestKey, oldest = k, v.expiresAt
			}
		}
		if oldestKey == "" {
			break
		}
		delete(pendingBinds, oldestKey)
	}
}

func CurrentProvider() factory.IOidcProvider {
	mu.Lock()
	defer mu.Unlock()
	return currentProvider
}

// Shutdown 销毁当前 OAuth provider，释放其持有的资源。供关闭流程调用。
func Shutdown() error {
	mu.Lock()
	defer mu.Unlock()
	if currentProvider == nil {
		return nil
	}
	err := currentProvider.Destroy()
	currentProvider = nil
	return err
}

func LoadProvider(name string, configJson string) error {
	mu.Lock()
	defer mu.Unlock()
	if currentProvider != nil {
		if err := currentProvider.Destroy(); err != nil {
			logger.Errorf("oauth", "Failed to destroy provider %s: %v", currentProvider.GetName(), err)
		}
	}
	constructor, exists := factory.GetConstructor(name)
	if !exists {
		return fmt.Errorf("provider %s not found", name)
	}
	currentProvider = constructor()
	if err := json.Unmarshal([]byte(configJson), currentProvider.GetConfiguration()); err != nil {
		return fmt.Errorf("failed to unmarshal config for provider %s: %w", name, err)
	}
	if err := currentProvider.Init(); err != nil {
		return fmt.Errorf("failed to initialize provider %s: %w", name, err)
	}
	return nil
}

func Initialize() error {
	cleanupRemovedProviders()
	once.Do(func() {
		all := factory.GetAllOidcProviders()
		for _, provider := range all {
			if _, err := database.GetOidcConfigByName(provider.GetName()); err == nil {
				continue
			}
			// 如果数据库中没有该提供者的配置，则保存默认配置
			config := provider.GetConfiguration()
			configBytes, err := json.Marshal(config)
			if err != nil {
				logger.Errorf("oauth", "Failed to marshal config for provider %s: %v", provider.GetName(), err)
				return
			}
			if err := database.SaveOidcConfig(&models.OidcProvider{
				Name:     provider.GetName(),
				Addition: string(configBytes),
			}); err != nil {
				logger.Errorf("oauth", "Failed to save default config for provider %s: %v", provider.GetName(), err)
				return
			}
		}
	})
	cfg, _ := config.GetAs[string](config.OAuthProviderKey, "github")
	if cfg == "" || cfg == "none" {
		LoadProvider("github", "{}")
		return nil
	}
	provider, err := database.GetOidcConfigByName(cfg)
	if err != nil {
		// 如果没有找到配置，使用github provider
		LoadProvider("github", "{}")
		return nil
	}
	if err := LoadProvider(provider.Name, provider.Addition); err != nil {
		logger.Errorf("oauth", "Failed to load OIDC provider %s: %v", provider.Name, err)
		return err
	}
	return nil
}

func cleanupRemovedProviders() {
	if err := database.DeleteOidcConfigByName(removedCloudflareAccessProvider); err != nil {
		logger.Errorf("oauth", "Failed to delete removed OIDC provider %s: %v", removedCloudflareAccessProvider, err)
	}

	cfg, _ := config.GetAs[string](config.OAuthProviderKey, "github")
	if cfg == removedCloudflareAccessProvider {
		if err := config.Set(config.OAuthProviderKey, "github"); err != nil {
			logger.Errorf("oauth", "Failed to reset removed OIDC provider %s: %v", removedCloudflareAccessProvider, err)
		}
	}
}

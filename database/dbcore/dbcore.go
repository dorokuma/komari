package dbcore

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/komari-monitor/komari/cmd/flags"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/internal/config"
	"github.com/komari-monitor/komari/internal/migrations"
	"github.com/komari-monitor/komari/internal/sqlitetune"
	logger "github.com/komari-monitor/komari/utils/log"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// zipDirectoryExcluding 将 srcDir 打包为 dstZip，exclude 是绝对路径集合需要排除
func zipDirectoryExcluding(srcDir, dstZip string, exclude map[string]struct{}) error {
	// 规范化排除路径为绝对路径
	normExclude := make(map[string]struct{}, len(exclude))
	for p := range exclude {
		abs, _ := filepath.Abs(p)
		normExclude[abs] = struct{}{}
	}

	out, err := os.Create(dstZip)
	if err != nil {
		return err
	}
	defer out.Close()

	zw := zip.NewWriter(out)
	defer zw.Close()

	absSrc, _ := filepath.Abs(srcDir)
	walkErr := filepath.Walk(absSrc, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		// 排除 backup.zip 本身
		if _, ok := normExclude[path]; ok {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		// 计算 zip 内相对路径
		rel, err := filepath.Rel(absSrc, path)
		if err != nil {
			return err
		}
		// 根目录跳过
		if rel == "." {
			return nil
		}
		// 替换为正斜杠
		zipName := filepath.ToSlash(rel)

		if info.IsDir() {
			_, err := zw.Create(zipName + "/")
			return err
		}
		// 普通文件
		fh, err := os.Open(path)
		if err != nil {
			return err
		}
		w, err := zw.Create(zipName)
		if err != nil {
			fh.Close()
			return err
		}
		if _, err := io.Copy(w, fh); err != nil {
			fh.Close()
			return err
		}
		fh.Close()
		return nil
	})
	if walkErr != nil {
		return walkErr
	}
	return zw.Close()
}

const (
	maxRestoreEntries        = 100_000
	maxRestoreFileSize int64 = 4 << 30 // 4 GiB
	maxRestoreTotal    int64 = 4 << 30 // 4 GiB
)

func safeZipTargetPath(absDst, entryName string, isDir bool) (string, error) {
	if entryName == "" || strings.ContainsRune(entryName, 0) || strings.Contains(entryName, "\\") {
		return "", fmt.Errorf("illegal file path in zip: %s", entryName)
	}
	if strings.HasPrefix(entryName, "/") || filepath.IsAbs(entryName) {
		return "", fmt.Errorf("illegal file path in zip: %s", entryName)
	}
	cleanName := filepath.Clean(entryName)
	if !isDir && (cleanName == "." || cleanName == "") {
		return "", fmt.Errorf("illegal file path in zip: %s", entryName)
	}
	targetPath := filepath.Join(absDst, cleanName)
	rel, err := filepath.Rel(absDst, targetPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("illegal file path in zip: %s", entryName)
	}
	return targetPath, nil
}

// unzipToDir 将 zipPath 解压到 dstDir，包含路径遍历、符号链接、单文件及全局解压上限保护。
func unzipToDir(zipPath, dstDir string) error {
	return unzipToDirWithLimits(zipPath, dstDir, maxRestoreEntries, maxRestoreFileSize, maxRestoreTotal)
}

func unzipToDirWithLimits(zipPath, dstDir string, maxEntries int, maxFileSize, maxTotalSize int64) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()

	if len(zr.File) > maxEntries {
		return fmt.Errorf("zip archive has too many entries: %d", len(zr.File))
	}

	if err := os.MkdirAll(dstDir, 0755); err != nil {
		return err
	}
	absDst, err := filepath.Abs(dstDir)
	if err != nil {
		return err
	}

	var totalWritten int64
	for _, f := range zr.File {
		if f.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("unsupported symlink entry in zip: %s", f.Name)
		}
		isDir := f.FileInfo().IsDir()
		targetPath, err := safeZipTargetPath(absDst, f.Name, isDir)
		if err != nil {
			return err
		}
		if isDir {
			if err := os.MkdirAll(targetPath, 0755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(targetPath), 0755); err != nil {
			return err
		}
		remaining := maxTotalSize - totalWritten
		fileLimit := maxFileSize
		if remaining < fileLimit {
			fileLimit = remaining
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(targetPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
		if err != nil {
			_ = rc.Close()
			return err
		}
		written, copyErr := io.Copy(out, io.LimitReader(rc, fileLimit+1))
		outCloseErr := out.Close()
		rcCloseErr := rc.Close()
		if copyErr != nil {
			_ = os.Remove(targetPath)
			return copyErr
		}
		if outCloseErr != nil {
			_ = os.Remove(targetPath)
			return outCloseErr
		}
		if rcCloseErr != nil {
			_ = os.Remove(targetPath)
			return rcCloseErr
		}
		if written > fileLimit {
			_ = os.Remove(targetPath)
			if written > maxFileSize {
				return fmt.Errorf("zip entry %s exceeds single-file extraction limit (%d bytes)", f.Name, maxFileSize)
			}
			return fmt.Errorf("zip archive exceeds total extraction limit (%d bytes)", maxTotalSize)
		}
		totalWritten += written
	}
	return nil
}

// restoreBackupIfPresent 若 dataDir/backup.zip 存在，先解压并校验到同分区临时目录，
// 打包留存 pre-restore-*.zip 快照后再原子替换 dataDir 顶层条目。任何阶段失败都会
// 保持或回滚现有数据并保留 pre-restore-*.zip，返回致命错误以禁止跌回首次安装向导。
func restoreBackupIfPresent(dataDir string) error {
	return restoreBackupIfPresentWithLimits(dataDir, maxRestoreEntries, maxRestoreFileSize, maxRestoreTotal)
}

func restoreBackupIfPresentWithLimits(dataDir string, maxEntries int, maxFileSize, maxTotalSize int64) error {
	absDataDir, err := filepath.Abs(dataDir)
	if err != nil {
		return fmt.Errorf("[restore] resolve data dir: %w", err)
	}
	backupZipPath := filepath.Join(absDataDir, "backup.zip")
	if _, statErr := os.Stat(backupZipPath); statErr != nil {
		if os.IsNotExist(statErr) {
			return nil
		}
		return fmt.Errorf("[restore] stat backup.zip: %w", statErr)
	}

	// 1. 先解压到同分区临时目录，验证通过前绝不动现有 ./data。
	stagingDir, err := os.MkdirTemp(absDataDir, ".restore-staging-*")
	if err != nil {
		return fmt.Errorf("[restore] create staging dir: %w", err)
	}
	defer os.RemoveAll(stagingDir)

	if err := unzipToDirWithLimits(backupZipPath, stagingDir, maxEntries, maxFileSize, maxTotalSize); err != nil {
		logger.Errorf("dbcore", "[restore] fatal: failed to extract backup.zip into staging dir: %v", err)
		return fmt.Errorf("[restore] extract backup.zip to staging dir: %w", err)
	}
	markupPath := filepath.Join(stagingDir, "komari-backup-markup")
	markupInfo, err := os.Stat(markupPath)
	if err != nil || markupInfo.IsDir() {
		logger.Errorf("dbcore", "[restore] fatal: invalid backup.zip: missing komari-backup-markup")
		return fmt.Errorf("[restore] invalid backup archive: missing komari-backup-markup")
	}
	if err := os.Remove(markupPath); err != nil {
		logger.Errorf("dbcore", "[restore] fatal: failed to remove staged komari-backup-markup: %v", err)
		return fmt.Errorf("[restore] remove staged markup: %w", err)
	}

	// 2. 解压校验通过后，将当前数据快照保存到 data/backup/pre-restore-*.zip。
	backupDir := filepath.Join(absDataDir, "backup")
	if err := os.MkdirAll(backupDir, 0755); err != nil {
		logger.Errorf("dbcore", "[restore] fatal: failed to create backup dir: %v", err)
		return fmt.Errorf("[restore] create backup dir: %w", err)
	}
	tsName := time.Now().UTC().Format("20060102-150405")
	bakPath := filepath.Join(backupDir, fmt.Sprintf("pre-restore-%s.zip", tsName))
	exclude := map[string]struct{}{
		backupZipPath: {},
		backupDir:     {},
		stagingDir:    {},
	}
	if zipErr := zipDirectoryExcluding(absDataDir, bakPath, exclude); zipErr != nil {
		_ = os.Remove(bakPath)
		logger.Errorf("dbcore", "[restore] fatal: failed to snapshot current data before restore: %v", zipErr)
		return fmt.Errorf("[restore] snapshot current data: %w", zipErr)
	}
	logger.Infof("dbcore", "[restore] current data zipped to %s", bakPath)

	// 3. 将现有顶层条目迁入同分区旧数据目录，再迁入已验证的 staging 条目；失败时完整回滚。
	oldDataDir, err := os.MkdirTemp(absDataDir, ".restore-old-*")
	if err != nil {
		logger.Errorf("dbcore", "[restore] fatal: failed to create rollback dir (snapshot kept at %s): %v", bakPath, err)
		return fmt.Errorf("[restore] create rollback dir: %w", err)
	}
	keepRollbackDir := false
	defer func() {
		if !keepRollbackDir {
			_ = os.RemoveAll(oldDataDir)
		}
	}()

	stagingBase := filepath.Base(stagingDir)
	oldDataBase := filepath.Base(oldDataDir)
	existingEntries, err := os.ReadDir(absDataDir)
	if err != nil {
		logger.Errorf("dbcore", "[restore] fatal: failed to read data dir (snapshot kept at %s): %v", bakPath, err)
		return fmt.Errorf("[restore] read data dir: %w", err)
	}

	var movedOld []string
	rollbackMovedOld := func() error {
		var rollbackErr error
		for i := len(movedOld) - 1; i >= 0; i-- {
			name := movedOld[i]
			if err := os.Rename(filepath.Join(oldDataDir, name), filepath.Join(absDataDir, name)); err != nil && rollbackErr == nil {
				rollbackErr = err
			}
		}
		return rollbackErr
	}

	for _, entry := range existingEntries {
		name := entry.Name()
		if name == "backup.zip" || name == "backup" || name == stagingBase || name == oldDataBase {
			continue
		}
		if err := os.Rename(filepath.Join(absDataDir, name), filepath.Join(oldDataDir, name)); err != nil {
			if rbErr := rollbackMovedOld(); rbErr != nil {
				keepRollbackDir = true
				logger.Errorf("dbcore", "[restore] fatal: move current data failed (%v) and rollback failed (%v); snapshot kept at %s", err, rbErr, bakPath)
			} else {
				logger.Errorf("dbcore", "[restore] fatal: move current data failed (%v); rolled back original data, snapshot kept at %s", err, bakPath)
			}
			return fmt.Errorf("[restore] move existing entry %q: %w", name, err)
		}
		movedOld = append(movedOld, name)
	}

	stagedEntries, err := os.ReadDir(stagingDir)
	if err != nil {
		if rbErr := rollbackMovedOld(); rbErr != nil {
			keepRollbackDir = true
			logger.Errorf("dbcore", "[restore] fatal: read staging dir failed (%v) and rollback failed (%v); snapshot kept at %s", err, rbErr, bakPath)
		}
		return fmt.Errorf("[restore] read staging dir: %w", err)
	}

	var movedNew []string
	for _, entry := range stagedEntries {
		name := entry.Name()
		if name == "backup" || name == "backup.zip" {
			continue
		}
		if err := os.Rename(filepath.Join(stagingDir, name), filepath.Join(absDataDir, name)); err != nil {
			for _, newName := range movedNew {
				_ = os.RemoveAll(filepath.Join(absDataDir, newName))
			}
			if rbErr := rollbackMovedOld(); rbErr != nil {
				// 若同分区迁回异常，尝试从 pre-restore-*.zip 恢复
				if unzipRbErr := unzipToDirWithLimits(bakPath, absDataDir, maxEntries, maxFileSize, maxTotalSize); unzipRbErr != nil {
					keepRollbackDir = true
					logger.Errorf("dbcore", "[restore] fatal: swap failed (%v), rename rollback failed (%v), snapshot rollback failed (%v); snapshot kept at %s", err, rbErr, unzipRbErr, bakPath)
				} else {
					logger.Errorf("dbcore", "[restore] fatal: swap failed (%v), restored from pre-restore snapshot %s", err, bakPath)
				}
			} else {
				logger.Errorf("dbcore", "[restore] fatal: swap failed (%v); rolled back original data, snapshot kept at %s", err, bakPath)
			}
			return fmt.Errorf("[restore] install staged entry %q: %w", name, err)
		}
		movedNew = append(movedNew, name)
	}

	logger.Infof("dbcore", "[restore] backup.zip extracted and swapped into %s", absDataDir)
	if rmErr := os.Remove(backupZipPath); rmErr != nil && !os.IsNotExist(rmErr) {
		logger.Errorf("dbcore", "[restore] failed to remove backup.zip: %v", rmErr)
	} else {
		logger.Infof("dbcore", "[restore] backup.zip removed")
	}
	return nil
}

var (
	instance *gorm.DB
	once     sync.Once
	initErr  error
)

// SystemVersionKey 是记录“上次启动所用版本标识”的配置键（存于 configs 表）。
// 取代旧的 ./data/.komari-version 文件：版本标识随配置库一起备份/恢复，
// 也避免额外的裸文件依赖。
const SystemVersionKey = "system_version"

const (
	mainSQLiteBusyTimeout       = 5 * time.Second
	mainSQLiteCacheSizeKB       = 8 * 1024
	mainSQLiteWALAutoCheckpoint = 256
	mainSQLiteJournalSizeLimit  = 1 << 20
)

// versionID 是当前构建的版本标识，由 SetVersionID 在 Initialize 前注入。
var versionID string

// nil means a fresh install; an empty value means an unmarked legacy install.
var lastRunVersion *string

func LastRunVersion() *string {
	return lastRunVersion
}

// dbFileExistedAtStartup 记录本次进程启动、打开数据库之前 komari.db 是否已存在，
// 用于区分“全新安装”与“从旧版升级（无版本标记）”。在 doInitialize 打开数据库
// 之前采集。
var dbFileExistedAtStartup bool

// SetVersionID 设置当前构建的版本标识（通常为 CurrentVersion+"-"+VersionHash），
// 用于版本升级检测与自动备份。应在 Initialize() 之前调用；为空则跳过升级备份。
func SetVersionID(id string) {
	versionID = id
}

// resolveDatabaseFile 返回当前使用的 SQLite 数据库文件路径。
func resolveDatabaseFile() string {
	dbFile := flags.DatabaseFile
	if dbFile == "" {
		dbFile = "./data/komari.db"
	}
	return dbFile
}

// backupOnVersionUpgrade 在检测到版本升级时，把当前 ./data 打包到
// ./data/backup/upgrade-{time}.zip，便于升级（含 metrics 迁移）异常时回滚。
//
// 版本标识存放于配置库（configs 表，键 system_version），因此本函数必须在
// config.SetDb 之后、一次性 metrics 迁移（InitStores）之前调用。
//
// 触发规则：
//   - versionID 为空：跳过（未注入版本，如部分测试场景）。
//   - 配置中无版本且启动前无数据库文件：全新安装，仅写版本，不备份。
//   - 配置中无版本但启动前已有数据库文件：从无版本标记的旧稳定版升级，备份。
//   - 配置中版本与当前不同：版本升级，备份。
//   - 配置中版本与当前一致：无需备份。
//
// 备份失败不阻止启动，但打印明确错误；备份成功（或无需备份）后写入/更新版本。
func backupOnVersionUpgrade() {
	prevVersion, readErr := config.GetAs[string](SystemVersionKey)
	prevVersion = strings.TrimSpace(prevVersion)
	versionRecorded := readErr == nil && prevVersion != ""
	lastRunVersion = nil
	if versionRecorded || dbFileExistedAtStartup {
		lastRunVersion = &prevVersion
	}

	if versionID == "" {
		return
	}

	// 版本未变化，无需备份。
	if versionRecorded && prevVersion == versionID {
		return
	}

	// 全新安装：配置中无版本且启动前无数据库文件，直接写版本不备份。
	if !versionRecorded && !dbFileExistedAtStartup {
		writeVersionMarker()
		return
	}

	// 需要备份（升级或从旧稳定版首次带版本标记启动）。
	// 先做一次 WAL checkpoint，确保 komari.db 主文件包含最新数据，
	// 避免备份出的库缺少仍留在 -wal 中的写入。
	if instance != nil {
		instance.Exec("PRAGMA wal_checkpoint(TRUNCATE);")
	}

	backupDir := filepath.Join(".", "data", "backup")
	if err := os.MkdirAll(backupDir, 0755); err != nil {
		logger.Errorf("dbcore", "[upgrade-backup] failed to create backup dir: %v", err)
		return
	}
	tsName := time.Now().UTC().Format("20060102-150405")
	bakPath := filepath.Join(backupDir, fmt.Sprintf("upgrade-%s.zip", tsName))
	backupZipPath := filepath.Join(".", "data", "backup.zip")
	if zipErr := zipDirectoryExcluding("./data", bakPath, map[string]struct{}{backupZipPath: {}, backupDir: {}}); zipErr != nil {
		logger.Errorf("dbcore", "[upgrade-backup] failed to backup ./data before upgrade (from %q to %q): %v", prevVersion, versionID, zipErr)
		return
	}
	logger.Infof("dbcore", "[upgrade-backup] ./data backed up to %s before upgrade (from %q to %q)", bakPath, prevVersion, versionID)

	writeVersionMarker()
}

// writeVersionMarker 将当前 versionID 写入配置库。
func writeVersionMarker() {
	if err := config.Set(SystemVersionKey, versionID); err != nil {
		logger.Errorf("dbcore", "[upgrade-backup] failed to persist version marker: %v", err)
	}
}

func buildSQLiteDSN(databaseFile string) string {
	if databaseFile == "" {
		databaseFile = "./data/komari.db"
	}

	params := fmt.Sprintf("_busy_timeout=%d&_txlock=immediate", mainSQLiteBusyTimeout.Milliseconds())
	separator := "?"
	if strings.Contains(databaseFile, "?") {
		separator = "&"
	}

	if strings.HasPrefix(databaseFile, "file:") {
		return databaseFile + separator + params
	}

	if databaseFile == ":memory:" {
		return "file::memory:?cache=shared&" + params
	}

	return "file:" + filepath.ToSlash(databaseFile) + separator + params
}

func mainSQLiteOptions() sqlitetune.Options {
	return sqlitetune.Options{
		BusyTimeout:           mainSQLiteBusyTimeout,
		CacheSizeKB:           mainSQLiteCacheSizeKB,
		MMapSizeBytes:         0,
		TempStoreMemory:       false,
		CacheSpill:            true,
		WALAutoCheckpoint:     mainSQLiteWALAutoCheckpoint,
		JournalSizeLimitBytes: mainSQLiteJournalSizeLimit,
		Synchronous:           sqlitetune.SynchronousNormal,
	}
}

// Initialize 显式初始化数据库连接与表结构，仅执行一次。
// 与 GetDBInstance 不同，Initialize 返回错误而非直接退出进程，
// 便于启动生命周期统一处理错误、以及在测试/CLI 命令中做隔离。
func Initialize() error {
	once.Do(func() {
		initErr = doInitialize()
	})
	return initErr
}

// GetDBInstance 返回全局数据库实例。
// 为兼容既有大量调用点，这里保留“出错即退出”的语义；
// 需要错误处理的启动流程应优先调用 Initialize()。
func GetDBInstance() *gorm.DB {
	if err := Initialize(); err != nil {
		logger.Fatalf("dbcore", "Failed to initialize database: %v", err)
	}
	return instance
}

// Close 关闭底层数据库连接，供关闭流程调用。
func Close() error {
	if instance == nil {
		return nil
	}
	sqlDB, err := instance.DB()
	if err != nil {
		return err
	}
	return sqlDB.Close()
}

func doInitialize() error {
	var err error

	// 在数据库初始化前执行：如果存在 ./data/backup.zip，先解压校验再原子替换；
	// 恢复失败必须返回致命错误中止启动，绝不清空数据跌回首次安装向导。
	if restoreErr := restoreBackupIfPresent("./data"); restoreErr != nil {
		return restoreErr
	}

	// 记录“打开数据库之前”komari.db 是否已存在，用于区分全新安装与旧版升级。
	// 必须在（可能的）恢复逻辑之后、gorm.Open 之前采集：恢复会解压出旧库，
	// gorm.Open 会创建空库。
	if _, statErr := os.Stat(resolveDatabaseFile()); statErr == nil {
		dbFileExistedAtStartup = true
	}

	logConfig := &gorm.Config{
		Logger:  logger.NewGormLogger(),
		NowFunc: func() time.Time { return time.Now().UTC() },
	}

	// 根据数据库类型选择不同的连接方式
	switch flags.ApplyDatabaseTypeNormalization() {
	case flags.DatabaseTypeSQLite:
		// _txlock=immediate lets writes acquire their lock before reads can
		// turn into a lock-upgrade conflict. sqlitetune applies the remaining
		// per-connection PRAGMAs whenever database/sql opens a connection.
		dsn := buildSQLiteDSN(flags.DatabaseFile)
		sqlDB, dbErr := sqlitetune.Open(dsn, mainSQLiteOptions())
		if dbErr != nil {
			return fmt.Errorf("open SQLite connection pool: %w", dbErr)
		}
		// SQLite has one writer. Keeping exactly one durable connection also
		// keeps connection-local cache and WAL limits stable for the main DB.
		sqlDB.SetMaxOpenConns(1)
		sqlDB.SetMaxIdleConns(1)
		sqlDB.SetConnMaxLifetime(0)
		sqlDB.SetConnMaxIdleTime(0)

		instance, err = gorm.Open(sqlite.New(sqlite.Config{Conn: sqlDB}), logConfig)
		if err != nil {
			_ = sqlDB.Close()
			return fmt.Errorf("failed to connect to SQLite3 database: %w", err)
		}
		if err := instance.Exec("PRAGMA wal_checkpoint(TRUNCATE)").Error; err != nil {
			logger.Errorf("dbcore", "Failed to checkpoint SQLite WAL at startup: %v", err)
		}
	default:
		return fmt.Errorf("unsupported database type: %s (supported: %s)", flags.DatabaseType, flags.SupportedDatabaseTypes())
	}
	if err := migrations.Run(migrations.Context{DB: instance}); err != nil {
		return fmt.Errorf("failed to run startup migrations: %w", err)
	}
	config.SetDb(instance)

	// 配置库就绪后、执行后续 AutoMigrate 之前：
	// 基于配置中的版本标记检测升级并自动备份 ./data，便于回滚。
	backupOnVersionUpgrade()

	// 自动迁移模型
	//
	// 注意：负载/GPU/ping 历史监控数据运行期全部走 metric store（默认 SQLite
	// ./data/metrics.db，或配置的 MySQL/PostgreSQL）。旧的 records /
	// records_long_term / gpu_records / ping_records 表不再建表、不再写入。
	// 若升级时旧表仍存在，管理员可通过升级向导显式导入并清理。
	// models.Record / models.PingRecord / models.GPURecord 结构体仍作为
	// metric store 的读写 DTO 和旧表导入 DTO 保留在 models 包中。
	// models.TrafficReportNotification 同样仅为旧数据库兼容保留，不再建表。

	err = instance.AutoMigrate(
		&models.User{},
		&models.Client{},
		&models.ClientTrafficLedger{},
		&models.Log{},
		&models.OfflineNotification{},
		&models.PingTask{},
		&models.OidcProvider{},
		&models.MessageSenderProvider{},
		&models.ThemeConfiguration{},
		&models.PluginConfiguration{},
	)
	if err != nil {
		return fmt.Errorf("failed to create tables: %w", err)
	}
	if err := instance.AutoMigrate(
		&models.Session{},
	); err != nil {
		logger.Errorf("dbcore", "Failed to create Session table, it may already exist: %v", err)
	}
	if err := instance.AutoMigrate(
		&models.Task{},
		&models.TaskResult{},
	); err != nil {
		logger.Errorf("dbcore", "Failed to create Task and TaskResult table, it may already exist: %v", err)
	}

	return nil
}

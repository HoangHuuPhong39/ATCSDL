import React, { useState, useEffect } from 'react';
import {
  X,
  Database,
  Radio,
  Download,
  Send,
  Terminal,
  Copy,
  Check,
  CheckCircle2,
  AlertTriangle,
  LogOut,
  Server,
  PlugZap,
  Save,
} from 'lucide-react';
import {
  DataSourceMode,
  DbConfigTestResult,
  DbUser,
  DefenseHealth,
  OracleDbConfig,
  OracleDbInfo,
} from '../types/ids';
import { maskHost, maskUsername } from '../utils/privacy';
import { formatLocalTime } from '../utils/timeFormat';

interface OracleBridgeModalProps {
  isOpen: boolean;
  onClose: () => void;
  users: DbUser[];
  isBridgeConnected: boolean;
  lastSyncTime: string | null;
  privacyMode: boolean;
  onExecuteOracleSql: (sql: string, dbUser: string) => Promise<string[]>;
  dsn?: string;
  dbInfo?: OracleDbInfo;
  dbConfig?: OracleDbConfig;
  defenseHealth?: DefenseHealth;
  dataSource?: DataSourceMode;
  activeMode?: DataSourceMode;
  onSwitchMode?: (mode: 'oracle_live' | 'simulation') => Promise<void> | void;
  onTestDbConfig?: (payload: Record<string, unknown>) => Promise<DbConfigTestResult>;
  onApplyDbConfig?: (payload: Record<string, unknown>) => Promise<DbConfigTestResult>;
  csrfToken?: string | null;
  onNotify?: (message: string, type?: 'success' | 'error' | 'info') => void;
  onLogout?: () => void;
}

function formatDsnDisplay(rawDsn: string, privacyMode: boolean): string {
  if (!privacyMode) return rawDsn;
  const colonIdx = rawDsn.indexOf(':');
  if (colonIdx > 0) {
    return `${maskHost(rawDsn.slice(0, colonIdx), true)}${rawDsn.slice(colonIdx)}`;
  }
  const slashIdx = rawDsn.indexOf('/');
  if (slashIdx > 0) {
    return `${maskHost(rawDsn.slice(0, slashIdx), true)}${rawDsn.slice(slashIdx)}`;
  }
  return maskHost(rawDsn, true);
}

const WORKSHEET_PRESETS = [
  {
    label: 'Lệnh 1 (User_U1.sql): Gian lận tăng lương NV1 lên 10000 (ORA-20002)',
    user: 'U1',
    sql: "UPDATE SYS.NV SET luong = 10000 WHERE manv = 'NV1';",
  },
  {
    label: 'Lệnh 2 (User_U1.sql): Cố tình xóa nhân viên NV2 (ORA-20001)',
    user: 'U1',
    sql: "DELETE FROM SYS.NV WHERE manv = 'NV2';",
  },
  {
    label: 'Lệnh 3 (User_U1.sql): Tấn công SQL Injection (OR 1=1)',
    user: 'U1',
    sql: "SELECT * FROM SYS.NV WHERE manv = 'NV1' OR 1=1;",
  },
  {
    label: 'Lệnh 4 (User_U1.sql): Chuỗi truy vấn Suy diễn Thống kê SDB (COUNT / SUM / AVG)',
    user: 'U3',
    sql: `SELECT COUNT(*) FROM SYS.NV WHERE gioitinh = 'Nam';
SELECT COUNT(*) FROM SYS.NV WHERE luong > 900;
SELECT SUM(luong) FROM SYS.NV WHERE luong > 900;
SELECT AVG(luong) FROM SYS.NV WHERE gioitinh = 'Nu';`,
  },
  {
    label: 'Lệnh 5: Truy vấn trực tiếp chạm bẫy Honeytoken (NV_TRAP)',
    user: 'U2',
    sql: "SELECT * FROM SYS.NV WHERE manv = 'NV_TRAP';",
  },
  {
    label: 'Lệnh 6: Truy cập trái phép kho khóa mã hóa (V$ENCRYPTION_KEYS)',
    user: 'U4',
    sql: 'SELECT * FROM V$ENCRYPTION_KEYS;',
  },
];

export const OracleBridgeModal: React.FC<OracleBridgeModalProps> = ({
  isOpen,
  onClose,
  users,
  isBridgeConnected,
  lastSyncTime,
  privacyMode,
  onExecuteOracleSql,
  dsn,
  dbInfo,
  dbConfig,
  defenseHealth,
  dataSource,
  activeMode: activeDataMode,
  onSwitchMode,
  onTestDbConfig,
  onApplyDbConfig,
  csrfToken,
  onNotify,
  onLogout,
}) => {
  const [modalTab, setModalTab] = useState<'database' | 'worksheet' | 'agent'>('database');
  const [selectedUser, setSelectedUser] = useState<string>('U1');
  const [sqlInput, setSqlInput] = useState<string>(
    "UPDATE SYS.NV SET luong = 10000 WHERE manv = 'NV1';\nDELETE FROM SYS.NV WHERE manv = 'NV2';"
  );
  const [isSending, setIsSending] = useState<boolean>(false);
  const [isSwitchingMode, setIsSwitchingMode] = useState<boolean>(false);
  const [isDownloading, setIsDownloading] = useState<boolean>(false);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [outputs, setOutputs] = useState<string[]>([]);
  const [copiedCmd, setCopiedCmd] = useState<boolean>(false);

  // Live Oracle Database Configuration form state
  const [cfgDsn, setCfgDsn] = useState<string>(dsn || 'localhost:1521/FREEPDB1');
  const [cfgUser, setCfgUser] = useState<string>('sys');
  const [cfgPassword, setCfgPassword] = useState<string>('');
  const [cfgAuthMode, setCfgAuthMode] = useState<'sysdba' | 'normal'>('sysdba');
  const [cfgOsAuth, setCfgOsAuth] = useState<boolean>(true);
  const [cfgClientMode, setCfgClientMode] = useState<'thin' | 'thick'>('thick');
  const [cfgLibDir, setCfgLibDir] = useState<string>('');
  const [cfgMonitoredUsers, setCfgMonitoredUsers] = useState<string>('U1,U2,U3,U4');
  const [cfgAutoDiscover, setCfgAutoDiscover] = useState<boolean>(false);
  const [cfgTargetOwner, setCfgTargetOwner] = useState<string>('');
  const [cfgTargetTable, setCfgTargetTable] = useState<string>('NV');
  const [cfgHoneytokenCol, setCfgHoneytokenCol] = useState<string>('MANV');
  const [cfgHoneytokenVal, setCfgHoneytokenVal] = useState<string>('NV_TRAP');
  const [cfgSensitiveCols, setCfgSensitiveCols] = useState<string>('LUONG,CMND');
  const [cfgAutoProvision, setCfgAutoProvision] = useState<boolean>(true);
  const [cfgRestoreDemo, setCfgRestoreDemo] = useState<boolean>(true);
  const [isTestingDb, setIsTestingDb] = useState<boolean>(false);
  const [isApplyingDb, setIsApplyingDb] = useState<boolean>(false);
  const [dbActionResult, setDbActionResult] = useState<DbConfigTestResult | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    setDownloadError(null);
    setDbActionResult(null);
    if (dbConfig) {
      setCfgDsn(dbConfig.oracle_dsn || dsn || 'localhost:1521/FREEPDB1');
      setCfgUser(dbConfig.oracle_user || 'sys');
      setCfgPassword('');
      setCfgAuthMode(dbConfig.oracle_auth_mode || 'sysdba');
      setCfgOsAuth(Boolean(dbConfig.oracle_os_auth));
      setCfgClientMode(dbConfig.oracle_client_mode || 'thin');
      setCfgLibDir(dbConfig.oracle_lib_dir || '');
      setCfgAutoDiscover(Boolean(dbConfig.auto_discover_users));
      setCfgMonitoredUsers(
        dbConfig.auto_discover_users ? 'AUTO' : (dbConfig.monitored_users || []).join(',')
      );
      setCfgTargetOwner(dbConfig.oracle_target_owner || '');
      setCfgTargetTable(dbConfig.oracle_target_table || 'NV');
      setCfgHoneytokenCol(dbConfig.oracle_honeytoken_column || 'MANV');
      setCfgHoneytokenVal(dbConfig.oracle_honeytoken_value || 'NV_TRAP');
      setCfgSensitiveCols((dbConfig.oracle_sensitive_columns || ['LUONG', 'CMND']).join(','));
      setCfgAutoProvision(Boolean(dbConfig.oracle_auto_provision_defense));
      setCfgRestoreDemo(Boolean(dbConfig.oracle_restore_demo_data));
    } else if (dsn) {
      setCfgDsn(dsn);
    }
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose, dbConfig, dsn]);

  if (!isOpen) return null;

  const buildDbConfigPayload = () => ({
    oracle_dsn: cfgDsn.trim(),
    oracle_user: cfgUser.trim(),
    ...(cfgPassword ? { oracle_password: cfgPassword } : {}),
    oracle_auth_mode: cfgAuthMode,
    oracle_os_auth: cfgOsAuth,
    oracle_client_mode: cfgClientMode,
    oracle_lib_dir: cfgLibDir.trim(),
    auto_discover_users: cfgAutoDiscover,
    monitored_users: cfgAutoDiscover ? 'AUTO' : cfgMonitoredUsers.trim(),
    oracle_target_owner: cfgTargetOwner.trim(),
    oracle_target_table: cfgTargetTable.trim() || 'NV',
    oracle_honeytoken_column: cfgHoneytokenCol.trim() || 'MANV',
    oracle_honeytoken_value: cfgHoneytokenVal.trim(),
    oracle_sensitive_columns: cfgSensitiveCols.trim(),
    oracle_auto_provision_defense: cfgAutoProvision,
    oracle_restore_demo_data: cfgTargetTable.trim().toUpperCase() === 'NV' ? cfgRestoreDemo : false,
    persist: true,
  });

  const handleTestDb = async () => {
    if (!onTestDbConfig || isTestingDb) return;
    setIsTestingDb(true);
    setDbActionResult(null);
    try {
      const result = await onTestDbConfig(buildDbConfigPayload());
      setDbActionResult(result);
    } finally {
      setIsTestingDb(false);
    }
  };

  const handleApplyDb = async () => {
    if (!onApplyDbConfig || isApplyingDb) return;
    setIsApplyingDb(true);
    setDbActionResult(null);
    try {
      const result = await onApplyDbConfig(buildDbConfigPayload());
      setDbActionResult(result);
      if (result.ok) {
        setCfgPassword('');
      }
    } finally {
      setIsApplyingDb(false);
    }
  };

  const appOrigin = typeof window !== 'undefined' ? window.location.origin : '';
  const resolvedDsn = dsn || 'localhost:1521/FREEPDB1';
  const serviceLabel = resolvedDsn.split('/').pop() || 'FREEPDB1';
  const displayDsn = formatDsnDisplay(resolvedDsn, privacyMode);
  const currentTargetMode: 'oracle_live' | 'simulation' =
    (activeDataMode ?? dataSource) === 'oracle_live' ? 'oracle_live' : 'simulation';

  const handleRunSqlSync = async () => {
    if (!sqlInput.trim()) return;
    setIsSending(true);
    try {
      const resOutputs = await onExecuteOracleSql(sqlInput, selectedUser);
      setOutputs(resOutputs);
    } finally {
      setIsSending(false);
    }
  };

  const handleModeSwitch = async (mode: 'oracle_live' | 'simulation') => {
    if (!onSwitchMode || isSwitchingMode || currentTargetMode === mode) return;
    setIsSwitchingMode(true);
    try {
      await onSwitchMode(mode);
    } finally {
      setIsSwitchingMode(false);
    }
  };

  const handleDownloadBridgeScript = async () => {
    setDownloadError(null);
    setIsDownloading(true);
    try {
      const res = await fetch('/api/oracle-bridge-bundle.zip', {
        method: 'GET',
        credentials: 'include',
      });
      if (!res.ok) {
        const msg =
          res.status === 401
            ? 'Phiên đăng nhập SOC đã hết hạn. Vui lòng đăng nhập lại để tải gói cầu nối oracle_ids_bridge_bundle.zip.'
            : `Không thể tải xuống oracle_ids_bridge_bundle.zip (HTTP ${res.status}).`;
        setDownloadError(msg);
        onNotify?.(msg, 'error');
        return;
      }
      const blob = await res.blob();
      const objectUrl = URL.createObjectURL(blob);
      try {
        const link = document.createElement('a');
        link.href = objectUrl;
        link.download = 'oracle_ids_bridge_bundle.zip';
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
      } finally {
        URL.revokeObjectURL(objectUrl);
      }
      onNotify?.('Đã tải xuống oracle_ids_bridge_bundle.zip thành công!', 'success');
    } catch {
      const msg = 'Lỗi kết nối khi tải xuống oracle_ids_bridge_bundle.zip từ máy chủ.';
      setDownloadError(msg);
      onNotify?.(msg, 'error');
    } finally {
      setIsDownloading(false);
    }
  };

  const safeCsrfDisplay = privacyMode ? '••••••••' : csrfToken || '<CSRF_TOKEN>';
  const curlExample = `curl -X POST "${appOrigin}/api/execute-oracle-sql" -b "soc_session=<SESSION>" -H "Content-Type: application/json" -H "X-CSRF-Token: ${safeCsrfDisplay}" -d "{\\"dbUser\\":\\"U1\\",\\"sql\\":\\"SELECT * FROM SYS.NV WHERE manv = 'NV1' OR 1=1;\\"}"`;

  const handleCopyCurl = () => {
    navigator.clipboard.writeText(curlExample);
    setCopiedCmd(true);
    setTimeout(() => setCopiedCmd(false), 2000);
  };

  const dataSourceBadge =
    dataSource === 'oracle_live'
      ? {
          label: 'Live Oracle',
          cls: 'bg-[var(--ok-soft)] text-[var(--ok)] border-[var(--ok)]/30',
        }
      : dataSource === 'disconnected'
      ? {
          label: 'Disconnected',
          cls: 'bg-[var(--danger-soft)] text-[var(--danger)] border-[var(--danger)]/30',
        }
      : {
          label: 'Simulator',
          cls: 'bg-[var(--warn-soft)] text-[var(--warn)] border-[var(--warn)]/30',
        };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="oracle-bridge-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="bg-[var(--surface)] border border-[var(--line)] rounded-xl w-full max-w-2xl shadow-2xl shadow-black/80 overflow-hidden flex flex-col max-h-[88vh]">
        {/* Header */}
        <div className="px-5 py-3.5 border-b border-[var(--line)] bg-[var(--surface)] flex items-center justify-between gap-2">
          <div id="oracle-bridge-modal-title" className="flex items-center gap-2.5 text-sm font-semibold text-[var(--text-1)] min-w-0">
            <Database className="w-4 h-4 text-[var(--accent)] shrink-0" />
            <span className="truncate">Cổng kết nối Oracle SQL Developer ({serviceLabel})</span>
            {dataSource && (
              <span
                className={`text-xs font-mono px-2 py-0.5 rounded border shrink-0 ${dataSourceBadge.cls}`}
              >
                {dataSourceBadge.label}
              </span>
            )}
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            {onLogout && (
              <button
                type="button"
                onClick={() => {
                  onClose();
                  onLogout();
                }}
                title="Đăng xuất phiên SOC"
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs font-medium text-[var(--text-3)] hover:text-[var(--danger)] hover:bg-[var(--danger-soft)] border border-transparent hover:border-[var(--danger)]/30 transition-colors cursor-pointer focus-visible:ring"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">Đăng xuất</span>
              </button>
            )}
            <button
              onClick={onClose}
              aria-label="Đóng cổng kết nối Oracle"
              className="w-7 h-7 rounded-md flex items-center justify-center text-[var(--text-3)] hover:text-[var(--text-1)] hover:bg-[var(--surface-hover)] transition-colors cursor-pointer focus-visible:ring"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Mode Switcher */}
        <div className="px-5 pt-3.5 bg-[var(--surface)] border-b border-[var(--line)] flex items-center justify-between flex-wrap gap-2 pb-3">
          <div className="flex items-center bg-[var(--surface-subtle)] border border-[var(--line)] rounded-lg p-1 gap-1 flex-wrap">
            <button
              type="button"
              onClick={() => setModalTab('database')}
              className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer flex items-center gap-1.5 focus-visible:ring ${
                modalTab === 'database'
                  ? 'bg-[var(--accent)] text-white font-semibold'
                  : 'text-[var(--text-3)] hover:text-[var(--text-1)]'
              }`}
            >
              <Server className="w-3.5 h-3.5" />
              <span>Cấu hình CSDL Oracle (Live)</span>
            </button>
            <button
              type="button"
              onClick={() => setModalTab('worksheet')}
              className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer flex items-center gap-1.5 focus-visible:ring ${
                modalTab === 'worksheet'
                  ? 'bg-[var(--accent)] text-white font-semibold'
                  : 'text-[var(--text-3)] hover:text-[var(--text-1)]'
              }`}
            >
              <Terminal className="w-3.5 h-3.5" />
              <span>SQL Simulator (Mô phỏng)</span>
            </button>
            <button
              type="button"
              onClick={() => setModalTab('agent')}
              className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer flex items-center gap-1.5 focus-visible:ring ${
                modalTab === 'agent'
                  ? 'bg-[var(--accent)] text-white font-semibold'
                  : 'text-[var(--text-3)] hover:text-[var(--text-1)]'
              }`}
            >
              <Radio className="w-3.5 h-3.5" />
              <span>Gói Bridge Agent</span>
            </button>
          </div>

          <div className="flex items-center gap-2.5 flex-wrap">
            {(dataSource || onSwitchMode) && onSwitchMode && (
              <div
                role="group"
                aria-label="Chế độ nguồn dữ liệu"
                className="flex items-center bg-[var(--surface-subtle)] border border-[var(--line)] rounded-lg p-0.5 gap-0.5 text-xs"
              >
                <button
                  type="button"
                  disabled={isSwitchingMode}
                  onClick={() => void handleModeSwitch('oracle_live')}
                  className={`px-2 py-1 rounded-md font-medium transition-colors cursor-pointer disabled:opacity-50 ${
                    currentTargetMode === 'oracle_live'
                      ? 'bg-[var(--ok-soft)] text-[var(--ok)] font-semibold'
                      : 'text-[var(--text-3)] hover:text-[var(--text-1)]'
                  }`}
                >
                  Live Oracle
                </button>
                <button
                  type="button"
                  disabled={isSwitchingMode}
                  onClick={() => void handleModeSwitch('simulation')}
                  className={`px-2 py-1 rounded-md font-medium transition-colors cursor-pointer disabled:opacity-50 ${
                    currentTargetMode === 'simulation'
                      ? 'bg-[var(--warn-soft)] text-[var(--warn)] font-semibold'
                      : 'text-[var(--text-3)] hover:text-[var(--text-1)]'
                  }`}
                >
                  Simulator
                </button>
              </div>
            )}

            <div className="flex items-center gap-2 text-xs font-mono">
              <span
                className={`w-2 h-2 rounded-full ${
                  isBridgeConnected ? 'bg-[var(--ok)] animate-pulse' : 'bg-[var(--accent)]'
                }`}
              />
              <span className="text-[var(--text-3)]">
                {isBridgeConnected
                  ? `Đồng bộ lúc ${formatLocalTime(lastSyncTime) || 'vừa xong'}`
                  : 'Sẵn sàng nhận sự kiện'}
              </span>
            </div>
          </div>
        </div>

        {/* Body */}
        <div className="p-5 overflow-y-auto space-y-4 text-xs">
          {modalTab === 'database' ? (
            <div className="space-y-4">
              {/* Live Oracle Instance Summary */}
              <div className="bg-[var(--surface-subtle)] border border-[var(--line)] rounded-lg p-3.5 space-y-2">
                <div className="flex items-center justify-between flex-wrap gap-2">
                  <div className="font-semibold text-[var(--text-1)] flex items-center gap-2">
                    <Database className="w-4 h-4 text-[var(--ok)]" />
                    <span>Trạng thái kết nối Oracle Database hiện tại</span>
                  </div>
                  <span className="font-mono text-xs text-[var(--text-3)]">
                    {dbInfo?.con_name || serviceLabel} · {displayDsn}
                  </span>
                </div>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1 text-xs font-mono">
                  <div className="bg-[var(--surface)] border border-[var(--line)] rounded p-2">
                    <div className="text-[var(--text-3)] font-sans">DB / PDB</div>
                    <div className="text-[var(--text-1)] font-semibold truncate">
                      {dbInfo?.db_name ? `${dbInfo.db_name}/${dbInfo.con_name || 'CDB'}` : serviceLabel}
                    </div>
                  </div>
                  <div className="bg-[var(--surface)] border border-[var(--line)] rounded p-2">
                    <div className="text-[var(--text-3)] font-sans">Đối tượng giám sát</div>
                    <div className="text-[var(--accent)] font-semibold truncate">
                      {defenseHealth?.target_object || dbInfo?.target_object || dbConfig?.target_object || 'SYS.NV'}
                    </div>
                  </div>
                  <div className="bg-[var(--surface)] border border-[var(--line)] rounded p-2">
                    <div className="text-[var(--text-3)] font-sans">Trigger / FGA</div>
                    <div className="text-[var(--text-1)] font-semibold">
                      {defenseHealth
                        ? `${defenseHealth.trigger_ok ? 'OK' : 'OFF'} / ${defenseHealth.fga_ok ? 'OK' : 'OFF'}`
                        : isBridgeConnected
                        ? 'Synced'
                        : '—'}
                    </div>
                  </div>
                  <div className="bg-[var(--surface)] border border-[var(--line)] rounded p-2">
                    <div className="text-[var(--text-3)] font-sans">Unified / Crypto Audit</div>
                    <div className="text-[var(--text-1)] font-semibold">
                      {defenseHealth
                        ? `${defenseHealth.audit_ok ? 'OK' : 'OFF'} / ${defenseHealth.crypto_policy_ok ? 'OK' : 'OFF'}`
                        : isBridgeConnected
                        ? 'Synced'
                        : '—'}
                    </div>
                  </div>
                </div>
                {dbInfo?.version && (
                  <div className="text-xs font-mono text-[var(--text-3)] truncate" title={dbInfo.version}>
                    Phiên bản: {dbInfo.version}
                  </div>
                )}
              </div>

              {/* Editable Oracle Connection Switcher */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="sm:col-span-2">
                  <label className="text-xs font-semibold uppercase tracking-wider text-[var(--text-3)] block mb-1">
                    Oracle DSN (host:port/service_name)
                  </label>
                  <input
                    type="text"
                    value={cfgDsn}
                    onChange={(e) => setCfgDsn(e.target.value)}
                    placeholder="localhost:1521/FREEPDB1 hoặc 192.168.1.10:1521/ORCLPDB1"
                    className="w-full bg-[var(--surface-hover)] border border-[var(--line)] rounded-lg px-3 py-2 font-mono text-xs text-[var(--text-1)] outline-none focus:border-[var(--accent)]"
                  />
                </div>

                <div>
                  <label className="text-xs font-semibold uppercase tracking-wider text-[var(--text-3)] block mb-1">
                    Tài khoản quản trị (ORACLE_USER)
                  </label>
                  <input
                    type="text"
                    value={cfgUser}
                    onChange={(e) => setCfgUser(e.target.value)}
                    placeholder="sys hoặc soc_auditor"
                    className="w-full bg-[var(--surface-hover)] border border-[var(--line)] rounded-lg px-3 py-2 font-mono text-xs text-[var(--text-1)] outline-none focus:border-[var(--accent)]"
                  />
                </div>

                <div>
                  <label className="text-xs font-semibold uppercase tracking-wider text-[var(--text-3)] block mb-1">
                    Mật khẩu (để trống nếu dùng OS Auth / giữ cũ)
                  </label>
                  <input
                    type="password"
                    value={cfgPassword}
                    disabled={cfgOsAuth}
                    onChange={(e) => setCfgPassword(e.target.value)}
                    placeholder={cfgOsAuth ? 'Đang bật OS Authentication' : '••••••••'}
                    className="w-full bg-[var(--surface-hover)] border border-[var(--line)] rounded-lg px-3 py-2 font-mono text-xs text-[var(--text-1)] outline-none focus:border-[var(--accent)] disabled:opacity-50"
                  />
                </div>

                <div>
                  <label className="text-xs font-semibold uppercase tracking-wider text-[var(--text-3)] block mb-1">
                    Chế độ xác thực (AUTH_MODE)
                  </label>
                  <select
                    value={cfgAuthMode}
                    onChange={(e) => setCfgAuthMode(e.target.value as 'sysdba' | 'normal')}
                    className="w-full bg-[var(--surface-hover)] border border-[var(--line)] rounded-lg px-3 py-2 font-mono text-xs text-[var(--text-1)] outline-none focus:border-[var(--accent)]"
                  >
                    <option value="sysdba">sysdba (Quản trị toàn quyền)</option>
                    <option value="normal">normal (User giám sát chuẩn)</option>
                  </select>
                </div>

                <div>
                  <label className="text-xs font-semibold uppercase tracking-wider text-[var(--text-3)] block mb-1">
                    Driver python-oracledb (CLIENT_MODE)
                  </label>
                  <select
                    value={cfgClientMode}
                    onChange={(e) => setCfgClientMode(e.target.value as 'thin' | 'thick')}
                    className="w-full bg-[var(--surface-hover)] border border-[var(--line)] rounded-lg px-3 py-2 font-mono text-xs text-[var(--text-1)] outline-none focus:border-[var(--accent)]"
                  >
                    <option value="thin">thin (Không cần Instant Client)</option>
                    <option value="thick">thick (Dùng Oracle Client / OS Auth)</option>
                  </select>
                </div>

                {cfgClientMode === 'thick' && (
                  <div className="sm:col-span-2">
                    <label className="text-xs font-semibold uppercase tracking-wider text-[var(--text-3)] block mb-1">
                      Thư mục Oracle Client (ORACLE_LIB_DIR)
                    </label>
                    <input
                      type="text"
                      value={cfgLibDir}
                      onChange={(e) => setCfgLibDir(e.target.value)}
                      placeholder="VD: D:\oracle\26ai\dbhomeFree\bin"
                      className="w-full bg-[var(--surface-hover)] border border-[var(--line)] rounded-lg px-3 py-2 font-mono text-xs text-[var(--text-1)] outline-none focus:border-[var(--accent)]"
                    />
                  </div>
                )}

                <div>
                  <label className="text-xs font-semibold uppercase tracking-wider text-[var(--text-3)] block mb-1">
                    Schema mục tiêu (ORACLE_TARGET_OWNER)
                  </label>
                  <input
                    type="text"
                    value={cfgTargetOwner}
                    onChange={(e) => setCfgTargetOwner(e.target.value)}
                    placeholder="Để trống = tự nhận (SYSTEM/SYS cho NV) hoặc nhập HR, BANK..."
                    className="w-full bg-[var(--surface-hover)] border border-[var(--line)] rounded-lg px-3 py-2 font-mono text-xs text-[var(--text-1)] outline-none focus:border-[var(--accent)]"
                  />
                </div>

                <div>
                  <label className="text-xs font-semibold uppercase tracking-wider text-[var(--text-3)] block mb-1">
                    Bảng nhạy cảm mục tiêu (ORACLE_TARGET_TABLE)
                  </label>
                  <input
                    type="text"
                    value={cfgTargetTable}
                    onChange={(e) => setCfgTargetTable(e.target.value)}
                    placeholder="NV hoặc EMPLOYEES, CUSTOMERS..."
                    className="w-full bg-[var(--surface-hover)] border border-[var(--line)] rounded-lg px-3 py-2 font-mono text-xs text-[var(--text-1)] outline-none focus:border-[var(--accent)]"
                  />
                </div>

                <div className="sm:col-span-2">
                  <div className="flex items-center justify-between mb-1">
                    <label className="text-xs font-semibold uppercase tracking-wider text-[var(--text-3)]">
                      Danh sách User giám sát (MONITORED_USERS)
                    </label>
                    <label className="inline-flex items-center gap-1.5 text-xs text-[var(--text-2)] cursor-pointer">
                      <input
                        type="checkbox"
                        checked={cfgAutoDiscover}
                        onChange={(e) => setCfgAutoDiscover(e.target.checked)}
                      />
                      <span>Tự động phát hiện toàn bộ user nghiệp vụ (AUTO)</span>
                    </label>
                  </div>
                  <input
                    type="text"
                    value={cfgAutoDiscover ? 'AUTO (Tất cả user non-system trong DBA_USERS)' : cfgMonitoredUsers}
                    disabled={cfgAutoDiscover}
                    onChange={(e) => setCfgMonitoredUsers(e.target.value)}
                    placeholder="U1,U2,U3,U4 hoặc APP_HR,APP_FIN"
                    className="w-full bg-[var(--surface-hover)] border border-[var(--line)] rounded-lg px-3 py-2 font-mono text-xs text-[var(--text-1)] outline-none focus:border-[var(--accent)] disabled:opacity-60"
                  />
                </div>

                <div>
                  <label className="text-xs font-semibold uppercase tracking-wider text-[var(--text-3)] block mb-1">
                    Cột / Giá trị Honeytoken
                  </label>
                  <div className="grid grid-cols-2 gap-1.5">
                    <input
                      type="text"
                      value={cfgHoneytokenCol}
                      onChange={(e) => setCfgHoneytokenCol(e.target.value)}
                      placeholder="MANV"
                      className="w-full bg-[var(--surface-hover)] border border-[var(--line)] rounded-lg px-2.5 py-2 font-mono text-xs text-[var(--text-1)] outline-none focus:border-[var(--accent)]"
                    />
                    <input
                      type="text"
                      value={cfgHoneytokenVal}
                      onChange={(e) => setCfgHoneytokenVal(e.target.value)}
                      placeholder="NV_TRAP"
                      className="w-full bg-[var(--surface-hover)] border border-[var(--line)] rounded-lg px-2.5 py-2 font-mono text-xs text-[var(--text-1)] outline-none focus:border-[var(--accent)]"
                    />
                  </div>
                </div>

                <div>
                  <label className="text-xs font-semibold uppercase tracking-wider text-[var(--text-3)] block mb-1">
                    Cột nhạy cảm (FGA)
                  </label>
                  <input
                    type="text"
                    value={cfgSensitiveCols}
                    onChange={(e) => setCfgSensitiveCols(e.target.value)}
                    placeholder="LUONG,CMND"
                    className="w-full bg-[var(--surface-hover)] border border-[var(--line)] rounded-lg px-3 py-2 font-mono text-xs text-[var(--text-1)] outline-none focus:border-[var(--accent)]"
                  />
                </div>
              </div>

              {/* Toggles */}
              <div className="flex flex-wrap items-center gap-4 bg-[var(--surface-subtle)] border border-[var(--line)] rounded-lg p-3">
                <label className="inline-flex items-center gap-2 text-xs text-[var(--text-2)] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={cfgOsAuth}
                    onChange={(e) => setCfgOsAuth(e.target.checked)}
                  />
                  <span>Dùng OS Authentication (ORACLE_OS_AUTH)</span>
                </label>
                <label className="inline-flex items-center gap-2 text-xs text-[var(--text-2)] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={cfgAutoProvision}
                    onChange={(e) => setCfgAutoProvision(e.target.checked)}
                  />
                  <span>Tự đồng bộ Trigger/FGA/Audit (tắt khi gắn vào CSDL Production chỉ đọc)</span>
                </label>
              </div>

              {/* Live Test / Apply Output */}
              {dbActionResult && (
                <div
                  role="status"
                  className={`p-3 rounded-lg border text-xs space-y-1 ${
                    dbActionResult.ok
                      ? 'bg-[var(--ok-soft)] border-[var(--ok)]/35 text-[var(--ok)]'
                      : 'bg-[var(--danger-soft)] border-[var(--danger)]/35 text-[var(--danger)]'
                  }`}
                >
                  <div className="font-semibold flex items-center gap-1.5">
                    {dbActionResult.ok ? (
                      <CheckCircle2 className="w-4 h-4 shrink-0" />
                    ) : (
                      <AlertTriangle className="w-4 h-4 shrink-0" />
                    )}
                    <span>
                      {dbActionResult.ok
                        ? dbActionResult.message || 'Kết nối Oracle Database thực tế thành công!'
                        : dbActionResult.error || 'Kết nối Oracle Database thất bại.'}
                    </span>
                  </div>
                  {dbActionResult.ok && dbActionResult.db_info && (
                    <div className="font-mono text-[var(--text-1)] text-xs space-y-0.5 pt-1">
                      <div>
                        • DB: {dbActionResult.db_info.db_name} / PDB: {dbActionResult.db_info.con_name} · Host: {dbActionResult.db_info.server_host}
                      </div>
                      {dbActionResult.discovered_users && (
                        <div>
                          • Users tìm thấy ({dbActionResult.discovered_users.length}):{' '}
                          {dbActionResult.discovered_users.join(', ') || 'Không có'}
                        </div>
                      )}
                      <div>
                        • Bảng mục tiêu ({dbActionResult.db_info.target_object}):{' '}
                        {dbActionResult.target_table_exists ? 'Tồn tại' : 'Chưa tìm thấy (chỉ giám sát Audit/User)'}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          ) : modalTab === 'worksheet' ? (
            <>
              <div className="bg-[var(--warn-soft)]/50 border border-[var(--warn)]/35 rounded-lg p-3 text-xs text-[var(--text-2)] leading-relaxed flex items-start gap-2.5">
                <AlertTriangle className="w-4 h-4 text-[var(--warn)] shrink-0 mt-0.5" />
                <div>
                  <strong>Chế độ mô phỏng (Simulator):</strong> Công cụ này chạy bộ phân tích SQL cục bộ để thử nghiệm kịch bản mà không tác động CSDL thật (sẽ chuyển nguồn dữ liệu sang <strong>Simulator</strong>). Để chạy <strong>100% thật trên Oracle Database</strong>, hãy thực thi trực tiếp trong Oracle SQL Developer / SQL*Plus và giữ Dashboard ở chế độ <strong>Live Oracle</strong>.
                </div>
              </div>

              {/* Quick preset selector */}
              <div className="space-y-1.5">
                <label className="text-xs font-semibold uppercase tracking-wider text-[var(--text-3)] block">
                  Câu lệnh mẫu nhanh (User_U1.sql / DEMO_COMMANDS.sql):
                </label>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                  {WORKSHEET_PRESETS.map((preset, idx) => (
                    <button
                      key={idx}
                      onClick={() => {
                        setSelectedUser(preset.user);
                        setSqlInput(preset.sql);
                      }}
                      className="text-left px-3 py-2 rounded-lg bg-[var(--surface-subtle)] hover:bg-[var(--surface-hover)] border border-[var(--line)] text-xs text-[var(--text-2)] hover:text-[var(--text-1)] transition-colors cursor-pointer truncate focus-visible:ring"
                      title={preset.label}
                    >
                      <span className="font-mono font-semibold text-[var(--accent)] mr-1.5">
                        [{maskUsername(preset.user, privacyMode)}]
                      </span>
                      <span>{preset.label.replace(/^Lệnh \d+.*?: /, '')}</span>
                    </button>
                  ))}
                </div>
              </div>

              {/* Session Connection & SQL Input */}
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label className="text-xs font-semibold uppercase tracking-wider text-[var(--text-3)] block mb-1">
                    Kết nối (Connection)
                  </label>
                  <select
                    value={selectedUser}
                    onChange={(e) => setSelectedUser(e.target.value)}
                    className="w-full bg-[var(--surface-hover)] border border-[var(--line)] rounded-lg text-[var(--text-1)] px-3 py-2 text-xs font-mono outline-none focus:border-[var(--accent)] cursor-pointer"
                  >
                    {users.map((u) => (
                      <option key={u.USERNAME} value={u.USERNAME}>
                        User_{maskUsername(u.USERNAME, privacyMode)} ({u.ACCOUNT_STATUS} · {u.DML_STATUS})
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="text-xs font-semibold uppercase tracking-wider text-[var(--text-3)] block mb-1">
                    Oracle Service (DSN)
                  </label>
                  <div className="w-full bg-[var(--surface-subtle)] border border-[var(--line)] rounded-lg text-[var(--text-2)] px-3 py-2 text-xs font-mono truncate" title={displayDsn}>
                    {displayDsn}
                  </div>
                </div>
                <div>
                  <label className="text-xs font-semibold uppercase tracking-wider text-[var(--text-3)] block mb-1">
                    Xác thực phiên
                  </label>
                  <div className="w-full bg-[var(--surface-subtle)] border border-[var(--line)] rounded-lg text-[var(--ok)] px-3 py-2 text-xs font-mono flex items-center gap-1.5">
                    <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                    <span>Mật khẩu đã mã hóa</span>
                  </div>
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="text-xs font-semibold uppercase tracking-wider text-[var(--text-3)]">
                    Câu lệnh SQL thực thi:
                  </label>
                  <span className="text-xs text-[var(--text-3)] font-mono">
                    Chạy 1 hoặc nhiều lệnh ngăn cách bằng ;
                  </span>
                </div>
                <textarea
                  rows={4}
                  value={sqlInput}
                  onChange={(e) => setSqlInput(e.target.value)}
                  placeholder="Dán câu lệnh SQL vừa chạy trên Oracle SQL Developer..."
                  className="w-full bg-[var(--surface-hover)] border border-[var(--line)] rounded-lg p-3 font-mono text-xs text-[var(--text-1)] outline-none focus:border-[var(--accent)] leading-relaxed"
                />
              </div>

              {outputs.length > 0 && (
                <div className="bg-[var(--surface-subtle)] border border-[var(--line)] rounded-lg p-3 space-y-1.5">
                  <div className="text-xs font-semibold uppercase text-[var(--ok)] font-mono">
                    Kết quả phản hồi từ Oracle DB-IDS:
                  </div>
                  {outputs.map((line, idx) => (
                    <div key={idx} className="font-mono text-xs text-[var(--text-2)]">
                      • {line}
                    </div>
                  ))}
                </div>
              )}
            </>
          ) : (
            <div className="space-y-4">
              <div className="bg-[var(--surface-subtle)] border border-[var(--line)] rounded-lg p-3.5 space-y-2.5">
                <div className="font-semibold text-[var(--text-1)] text-xs flex items-center gap-2">
                  <Download className="w-4 h-4 text-[var(--accent)]" />
                  <span>Cách 1: Tải gói Bridge hoàn chỉnh &amp; chạy Agent (<code className="font-mono text-[var(--accent)]">python oracle/bridge.py</code>)</span>
                </div>
                <p className="text-xs text-[var(--text-2)] leading-relaxed">
                  Tải và giải nén gói <code className="text-[var(--accent)] font-mono">oracle_ids_bridge_bundle.zip</code> (bao gồm đầy đủ <code className="font-mono">oracle/*.py</code>, <code className="font-mono">shared/detection_policy.json</code>, <code className="font-mono">oracle/requirements.txt</code>, <code className="font-mono">oracle/SYS_FREEPDB1.sql</code>, <code className="font-mono">.env.example</code>) trên máy chạy Oracle. Sau khi giải nén, cấu hình <code className="font-mono">.env</code> từ <code className="font-mono">.env.example</code>, cài đặt thư viện bằng <code className="font-mono text-[var(--accent)]">pip install -r oracle/requirements.txt</code> rồi chạy <code className="font-mono text-[var(--accent)]">python oracle/bridge.py</code> từ thư mục gốc vừa giải nén để đồng bộ Audit Trail &amp; Triggers tự động về Dashboard.
                </p>
                <div className="pt-1 space-y-2">
                  <button
                    type="button"
                    onClick={() => void handleDownloadBridgeScript()}
                    disabled={isDownloading}
                    className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-[var(--accent)] hover:opacity-90 text-white font-semibold text-xs transition-all cursor-pointer focus-visible:ring shadow-xs disabled:opacity-50 disabled:cursor-not-allowed"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>{isDownloading ? 'Đang tải gói ZIP...' : 'Tải gói Bridge (oracle_ids_bridge_bundle.zip)'}</span>
                  </button>
                  {downloadError && (
                    <div
                      role="alert"
                      className="p-2.5 rounded-lg bg-[var(--danger-soft)] border border-[var(--danger)]/35 text-[var(--danger)] text-xs flex items-start gap-2"
                    >
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                      <span>{downloadError}</span>
                    </div>
                  )}
                </div>
              </div>

              <div className="bg-[var(--surface-subtle)] border border-[var(--line)] rounded-lg p-3.5 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-[var(--text-1)] text-xs">
                    Cách 2: Gửi sự kiện qua REST Webhook từ Terminal
                  </span>
                  <button
                    onClick={handleCopyCurl}
                    className="inline-flex items-center gap-1 text-xs text-[var(--accent)] hover:underline cursor-pointer"
                  >
                    {copiedCmd ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-[var(--ok)]" />
                        <span className="text-[var(--ok)]">Đã sao chép</span>
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5" />
                        <span>Sao chép lệnh</span>
                      </>
                    )}
                  </button>
                </div>
                <pre className="bg-[var(--bg)] p-3 rounded-lg border border-[var(--line)] font-mono text-xs text-[var(--text-2)] overflow-x-auto">
                  {curlExample}
                </pre>
              </div>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="px-5 py-3 border-t border-[var(--line)] bg-[var(--surface)] flex items-center justify-between gap-2">
          <div className="text-xs text-[var(--text-3)] font-mono">
            Tự động làm mới: 3s · Bảo mật thông tin: {privacyMode ? 'Bật' : 'Tắt'}
          </div>
          <div className="flex items-center gap-2">
            {modalTab === 'database' && onTestDbConfig && (
              <button
                type="button"
                onClick={() => void handleTestDb()}
                disabled={isTestingDb || isApplyingDb}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[var(--surface-hover)] hover:bg-[var(--surface-subtle)] border border-[var(--line)] text-[var(--text-1)] text-xs font-semibold transition-colors cursor-pointer focus-visible:ring disabled:opacity-50"
              >
                <PlugZap className="w-3.5 h-3.5 text-[var(--ok)]" />
                <span>{isTestingDb ? 'Đang kiểm tra...' : 'Kiểm tra kết nối'}</span>
              </button>
            )}
            {modalTab === 'database' && onApplyDbConfig && (
              <button
                type="button"
                onClick={() => void handleApplyDb()}
                disabled={isTestingDb || isApplyingDb}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[var(--accent)] hover:opacity-90 text-white text-xs font-semibold transition-all shadow-xs cursor-pointer focus-visible:ring disabled:opacity-50"
              >
                <Save className="w-3.5 h-3.5" />
                <span>{isApplyingDb ? 'Đang áp dụng...' : 'Áp dụng & Lưu (.env)'}</span>
              </button>
            )}
            {modalTab === 'worksheet' && (
              <button
                onClick={handleRunSqlSync}
                disabled={isSending}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[var(--accent)] hover:opacity-90 text-white text-xs font-semibold transition-all shadow-xs cursor-pointer focus-visible:ring disabled:opacity-50"
              >
                <Send className="w-3.5 h-3.5" />
                <span>{isSending ? 'Đang gửi...' : 'Chạy mô phỏng'}</span>
              </button>
            )}
            <button
              onClick={onClose}
              className="px-4 py-2 rounded-lg bg-[var(--surface-hover)] hover:bg-[var(--surface-subtle)] border border-[var(--line)] text-[var(--text-2)] hover:text-[var(--text-1)] text-xs font-medium transition-colors cursor-pointer focus-visible:ring"
            >
              Đóng
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};

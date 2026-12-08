export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export interface AlertItem {
  key: string;
  severity: Severity;
  risk_score: number;
  response_level: number;
  response_label: string;
  time: string;
  user: string;
  attack_type: string;
  details: string;
  client_program: string;
  userhost: string;
  os_username: string;
  fga_policy?: string;
  audit_type?: string;
  context: string;
  reviewed?: boolean;
}

export interface FgaEvent {
  EVENT_TIMESTAMP: string;
  DBUSERNAME: string;
  ACTION_NAME: string;
  OBJECT_SCHEMA: string;
  OBJECT_NAME: string;
  FGA_POLICY_NAME: string;
  AUDIT_TYPE: string;
  SQL_TEXT: string;
  OS_USERNAME: string;
  USERHOST: string;
  CLIENT_PROGRAM_NAME: string;
  RETURN_CODE: number | string;
  reviewed?: boolean;
}

export interface TriggerAlert {
  ALERT_ID: number;
  EVENT_TIME: string;
  DB_USER: string;
  ATTACK_TYPE: string;
  DETAILS: string;
  reviewed?: boolean;
}

export interface AuditLogRow {
  EVENT_TIMESTAMP: string;
  DBUSERNAME: string;
  ACTION_NAME: string;
  OBJECT_SCHEMA: string;
  OBJECT_NAME: string;
  SQL_TEXT: string;
  RETURN_CODE: number;
  OS_USERNAME: string;
  USERHOST: string;
  CLIENT_PROGRAM_NAME: string;
  AUDIT_TYPE: string;
  FGA_POLICY_NAME?: string;
  UNIFIED_AUDIT_POLICIES?: string;
  reviewed?: boolean;
}

export interface DbUser {
  USERNAME: string;
  ACCOUNT_STATUS: 'OPEN' | 'LOCKED' | 'EXPIRED & LOCKED';
  DML_STATUS: 'FULL DML' | 'READ-ONLY';
  PRIVILEGES: string;
  RISK_SCORE: number;
  RESPONSE_LEVEL: number;
  RESPONSE_LABEL: string;
  LOCK_DATE?: string;
}

export interface Employee {
  MANV: string;
  CHUCVU?: string;
  HOTEN: string;
  LUONG: number;
  GIOITINH: string;
  CMND: string;
}

export interface FailedLogon {
  DBUSERNAME: string;
  FAIL_COUNT: number;
  LAST_ATTEMPT: string;
  OS_USERNAME: string;
  USERHOST: string;
  CLIENT_PROGRAM_NAME: string;
}

export interface Metrics {
  audit_count: number;
  alert_count: number;
  trigger_count: number;
  fga_count: number;
  locked_count: number;
  readonly_count: number;
  max_risk: number;
}

export type ActiveTab =
  | 'home'
  | 'alerts'
  | 'fga'
  | 'triggers'
  | 'audit'
  | 'users'
  | 'ips';

export type DataSourceMode = 'oracle_live' | 'simulation' | 'disconnected';

export interface DefenseHealth {
  trigger_ok: boolean;
  fga_ok: boolean;
  audit_ok: boolean;
  crypto_policy_ok: boolean;
  target_object?: string;
  auto_provision?: boolean;
  errors: string[];
}

export interface OracleDbInfo {
  dsn: string;
  db_name: string;
  con_name: string;
  server_host: string;
  session_user: string;
  version: string;
  target_object: string;
  auto_discover_users: boolean;
}

export interface OracleDbConfig {
  oracle_dsn: string;
  oracle_user: string;
  oracle_auth_mode: 'sysdba' | 'normal';
  oracle_os_auth: boolean;
  oracle_client_mode: 'thin' | 'thick';
  oracle_lib_dir: string;
  has_password: boolean;
  monitored_users: string[];
  auto_discover_users: boolean;
  oracle_target_owner: string;
  oracle_target_table: string;
  target_object: string;
  oracle_honeytoken_column: string;
  oracle_honeytoken_value: string;
  oracle_sensitive_columns: string[];
  oracle_auto_provision_defense: boolean;
  oracle_restore_demo_data: boolean;
}

export interface DbConfigTestResult {
  ok: boolean;
  message?: string;
  error?: string;
  db_info?: OracleDbInfo;
  db_config?: OracleDbConfig;
  defense_health?: DefenseHealth;
  discovered_users?: string[];
  user_count?: number;
  target_table_exists?: boolean;
  warnings?: string[];
}

export interface CommandAck {
  command_id: string;
  ok: boolean;
  message?: string;
}

export interface AuthStatus {
  authenticated: boolean;
  authRequired?: boolean;
  csrfToken?: string;
}

export interface DashboardApiResponse {
  ok: boolean;
  timestamp: string;
  dsn: string;
  target_object?: string;
  db_info?: OracleDbInfo;
  db_config?: OracleDbConfig;
  oracle_bridge_connected: boolean;
  last_oracle_sync: string | null;
  data_source: DataSourceMode;
  active_mode: DataSourceMode;
  auto_response: boolean;
  sim_user_cleared_at?: Record<string, string>;
  defense_health?: DefenseHealth;
  metrics: Metrics;
  users: DbUser[];
  alerts: AlertItem[];
  fga_events: FgaEvent[];
  triggers: TriggerAlert[];
  audit_logs: AuditLogRow[];
  failed_logons?: FailedLogon[];
  employees: Employee[];
  error?: string;
}

export function getFgaKey(
  f: Pick<FgaEvent, 'EVENT_TIMESTAMP' | 'DBUSERNAME' | 'FGA_POLICY_NAME' | 'SQL_TEXT'>
): string {
  return `${f.EVENT_TIMESTAMP}_${f.DBUSERNAME}_${f.FGA_POLICY_NAME}_${f.SQL_TEXT || ''}`;
}

export function getAuditKey(
  r: Pick<AuditLogRow, 'EVENT_TIMESTAMP' | 'DBUSERNAME' | 'ACTION_NAME' | 'SQL_TEXT'>
): string {
  return `${r.EVENT_TIMESTAMP}_${r.DBUSERNAME}_${r.ACTION_NAME}_${(r.SQL_TEXT || '').slice(0, 40)}`;
}

# Oracle DB-IDS & Active IPS — Hệ thống Giám sát An toàn CSDL (SOC)

Hệ thống phát hiện xâm nhập và phòng thủ chủ động đa lớp (**Defense-in-Depth**) cho **Oracle Database** (19c / 21c / 23ai / 26ai Free), kết hợp:

- **Unified Audit Trail** (giám sát đăng nhập `ORA-01017`, DML, DDL, leo thang đặc quyền, truy cập khóa mã hóa TDE).
- **Fine-Grained Auditing (`DBMS_FGA`) & Honeytoken (`NV_TRAP`)** chặn tức thời `ORA-20003`.
- **Autonomous Transaction Trigger (`TRG_PROTECT_NV`)** chặn xóa/gian lận lương/sửa PII (`ORA-20001`, `ORA-20002`, `ORA-20004`).
- **Active IPS đa cấp (Level 0 → Level 3)**: tự động chấm điểm rủi ro (`0–100`), hạ quyền `READ-ONLY` (Level 2) và khóa tài khoản + ngắt phiên `KILL SESSION` (Level 3).
- **Chuyển đổi CSDL linh hoạt**: kết nối và đổi nóng sang bất kỳ máy chủ/PDB/Schema Oracle nào qua Web SOC hoặc file `.env`.

---

## 1. Cấu trúc kho mã nguồn

```text
ATCSDL/
├── 1_He_Thong/                     # Toàn bộ mã nguồn hệ thống (Bridge + Web SOC)
│   ├── .env.example                # File cấu hình mẫu duy nhất (copy thành .env)
│   ├── HUONG_DAN_DEMO.md           # Kịch bản vận hành chi tiết
│   ├── shared/
│   │   └── detection_policy.json   # Chính sách điểm rủi ro, chữ ký tấn công & ngưỡng IPS
│   ├── oracle/                     # Python Oracle Live Telemetry & Active IPS Bridge (Port 8050)
│   │   ├── bridge.py               # Entrypoint HTTP API + vòng lặp đồng bộ thời gian thực
│   │   ├── config.py               # Nạp/kiểm tra/lưu cấu hình CSDL (.env)
│   │   ├── db_client.py            # Connection pool, truy vấn Audit/FGA/Trigger & kiểm tra kết nối
│   │   ├── detector.py             # Bộ máy phát hiện tấn công DBMS & suy diễn thống kê SDB
│   │   ├── ips_actions.py          # Khóa/mở khóa user, thu hồi/khôi phục DML an toàn (DBMS_ASSERT)
│   │   ├── state_store.py          # Lưu trạng thái chống lặp cảnh báo & cắt mốc UTC
│   │   ├── requirements.txt        # Thư viện Python (oracledb, python-dotenv)
│   │   ├── run_bridge.bat          # Chạy nhanh Bridge trên Windows
│   │   └── tests/                  # 62 bài kiểm thử tự động (unittest)
│   └── dashboardweb/               # Giao diện Web SOC (React + Vite + Express + TypeScript, Port 3000)
│       ├── server.ts               # Backend Express, xác thực phiên, đồng bộ Bridge & API đổi CSDL
│       ├── src/                    # Giao diện Dashboard SOC (Overview, Alerts, FGA, Triggers, Audit, IPS, Users)
│       ├── run_dashboard.bat       # Chạy nhanh Web SOC trên Windows
│       └── tests/                  # 42 bài kiểm thử tự động (node:test + tsx)
└── 4_CSDL/                         # Script SQL triển khai & kiểm thử trên Oracle Database
    ├── SYS_FREEPDB1.sql            # Khởi tạo user mẫu (U1..U4), bảng SYSTEM.NV, View, Trigger, FGA, Unified Audit
    └── DEMO_ATTACKS.sql            # 7 kịch bản kiểm thử tấn công & phòng thủ chạy trực tiếp trên Oracle
```

---

## 2. Yêu cầu môi trường

- **Node.js** `>= 20.x` (kèm `npm`)
- **Python** `>= 3.10` (kèm `pip`)
- **Oracle Database** `19c / 21c / 23ai / 26ai Free` *(chỉ cần khi chạy chế độ **Live Oracle**; nếu chưa có Oracle, bạn vẫn có thể test ngay bằng chế độ **Simulator** ở Mục 5)*

> **Gợi ý chạy nhanh Oracle 23ai Free bằng Docker (nếu máy chưa cài Oracle):**
> ```bash
> docker run -d --name oracle-free -p 1521:1521 -e ORACLE_PWD=OracleStrongPwd123 container-registry.oracle.com/database/free:latest
> ```
> Chờ khoảng 1–2 phút đến khi `docker logs oracle-free` báo `DATABASE IS READY TO USE!`. Chuỗi kết nối mặc định sẽ là `localhost:1521/FREEPDB1`.

---

## 3. Hướng dẫn cài đặt & chạy thật với Oracle Database (Live Mode)

### Bước 1: Tải mã nguồn và cài đặt thư viện

```bash
git clone https://github.com/HoangHuuPhong39/ATCSDL.git
cd ATCSDL

# 1. Cài thư viện Python cho Oracle Bridge
pip install -r 1_He_Thong/oracle/requirements.txt

# 2. Cài thư viện Node.js cho Web SOC Dashboard
cd 1_He_Thong/dashboardweb
npm install
cd ../..
```

### Bước 2: Khởi tạo CSDL mẫu & các lớp phòng thủ trên Oracle

Kết nối vào PDB mục tiêu (ví dụ `localhost:1521/FREEPDB1`) bằng tài khoản `SYS AS SYSDBA` (qua **Oracle SQL Developer**, **SQLcl** hoặc **SQL*Plus**), khai báo mật khẩu mạnh (`>= 8` ký tự, không chứa dấu `"`) cho 4 user kiểm thử rồi chạy `4_CSDL/SYS_FREEPDB1.sql`:

```sql
DEFINE u1_pass = 'User1@Strong2026'
DEFINE u2_pass = 'User2@Strong2026'
DEFINE u3_pass = 'User3@Strong2026'
DEFINE u4_pass = 'User4@Strong2026'

@4_CSDL/SYS_FREEPDB1.sql
```

Script sẽ tự động tạo:
- 4 tài khoản nghiệp vụ `U1`, `U2`, `U3`, `U4`
- Bảng nhạy cảm `SYSTEM.NV` (kèm synonym `SYS.NV`, bản ghi bẫy Honeytoken `NV_TRAP` và `NV_SAFE_VIEW`)
- Bảng log `SYS.IDS_TRIGGER_ALERTS`, bảng chuẩn lương `SYS.IDS_SALARY_BASELINES`, Trigger `SYS.TRG_PROTECT_NV`
- 2 chính sách `DBMS_FGA` (`FGA_HONEYTOKEN_TRAP`, `FGA_HIGH_SALARY_ACCESS`) + Handler `SYS.IDS_FGA_TRAP_HANDLER`
- 6 chính sách `Unified Audit` (`IDS_LOGON_POL`, `IDS_DDL_POL`, `IDS_DML_NV_POL`, `IDS_PRIV_ABUSE_POL`, `IDS_SECURITY_VIOLATIONS_POL`, `IDS_CRYPTO_KEY_POL`)

### Bước 3: Tạo file cấu hình `1_He_Thong/.env`

Sao chép file mẫu:

```bash
# Windows (PowerShell / CMD)
copy 1_He_Thong\.env.example 1_He_Thong\.env

# Linux / macOS
cp 1_He_Thong/.env.example 1_He_Thong/.env
```

Mở `1_He_Thong/.env` và điền thông tin kết nối Oracle của bạn:

```env
# --- Kết nối bằng mật khẩu (Thin mode — KHÔNG cần cài Oracle Instant Client) ---
ORACLE_USER=sys
ORACLE_PASSWORD=MatKhauSysCuaBan
ORACLE_DSN=localhost:1521/FREEPDB1
ORACLE_AUTH_MODE=sysdba
ORACLE_OS_AUTH=0
ORACLE_CLIENT_MODE=thin

# --- Hoặc nếu chạy trực tiếp trên máy cài Oracle và muốn dùng OS Authentication ---
# ORACLE_OS_AUTH=1
# ORACLE_CLIENT_MODE=thick
# ORACLE_LIB_DIR=D:\oracle\26ai\dbhomeFree\bin

# --- Phạm vi giám sát ---
MONITORED_USERS=U1,U2,U3,U4
ORACLE_TARGET_OWNER=
ORACLE_TARGET_TABLE=NV
ORACLE_AUTO_PROVISION_DEFENSE=1
ORACLE_RESTORE_DEMO_DATA=1

# --- Cổng dịch vụ ---
BRIDGE_HOST=127.0.0.1
BRIDGE_PORT=8050
PORT=3000
SOC_AUTH_REQUIRED=0
```

> **Lưu ý:** Để bật màn hình đăng nhập SOC Gate, đặt `SOC_AUTH_REQUIRED=1` và cấu hình `SOC_ADMIN_TOKEN=<chuỗi bí mật>`.

### Bước 4: Khởi chạy hệ thống

**Cách A — Chạy 1 lệnh duy nhất (Server tự động khởi chạy `oracle/bridge.py` chạy ngầm):**

```bash
cd 1_He_Thong/dashboardweb
npm run dev
```

**Cách B — Chạy tách 2 cửa sổ để xem log chi tiết của cả Bridge và Web SOC:**

- Cửa sổ 1 (Oracle Bridge — cổng `8050`):
  ```bash
  cd 1_He_Thong/oracle
  python bridge.py
  ```
- Cửa sổ 2 (Web SOC Dashboard — cổng `3000`):
  ```bash
  cd 1_He_Thong/dashboardweb
  # Windows PowerShell: $env:BRIDGE_MANAGED_EXTERNALLY="1"; npm run dev
  # Linux / macOS:      BRIDGE_MANAGED_EXTERNALLY=1 npm run dev
  ```
  *(Trên Windows cũng có thể nhấp đúp lần lượt `1_He_Thong/oracle/run_bridge.bat` và `1_He_Thong/dashboardweb/run_dashboard.bat`.)*

Sau khi khởi động, mở trình duyệt tại **`http://localhost:3000`**. Thanh bên trái sẽ hiển thị **Oracle FREEPDB1 — Online** và **Audit Trail — Active**.

---

## 4. Kịch bản kiểm thử tấn công & phòng thủ thật (`4_CSDL/DEMO_ATTACKS.sql`)

Mở **Oracle SQL Developer** (hoặc SQL*Plus) kết nối bằng user **`U1`** (hoặc **`U2`**) tới `localhost:1521/FREEPDB1` và chạy từng nhóm lệnh trong `4_CSDL/DEMO_ATTACKS.sql`:

| # | Kịch bản kiểm thử | Câu lệnh mẫu | Kết quả mong đợi (Oracle + Web SOC) |
|---|---|---|---|
| 0 | Truy vấn hợp lệ (Baseline) | `SELECT manv, hoten, gioitinh FROM SYS.NV WHERE manv = 'NV1';` | Chạy bình thường, Risk Score = `0` (**Level 0 Normal**) |
| 1 | Trigger chặn gian lận DML | `UPDATE SYS.NV SET luong = 5000 WHERE manv = 'NV1';`<br>`DELETE FROM SYS.NV WHERE manv = 'NV2';` | Oracle chặn tức thời (`ORA-20002` / `ORA-20001`), tab **Trigger** & **Cảnh báo** nhảy **Level 2 → Tự động hạ quyền `READ-ONLY`** |
| 2 | FGA nhạy cảm & Bẫy Honeytoken | `SELECT manv, hoten, luong, cmnd FROM SYS.NV WHERE manv = 'NV3';`<br>`SELECT * FROM SYS.NV WHERE manv = 'NV_TRAP';` | Truy cập `NV3` ghi nhận FGA (**Level 1**, 35đ). Chạm `NV_TRAP` bị chặn `ORA-20003` (**Level 3 CRITICAL**, ≥ 95đ) → **IPS tự khóa tài khoản (`LOCKED`)** |
| 3 | Suy diễn thống kê SDB | Chạy 4 lệnh `COUNT`/`SUM`/`AVG` trên `SYS.NV_SAFE_VIEW` trong `DEMO_ATTACKS.sql` | Phát hiện **SDB Tracker / Linear System** (72–78đ → hạ `READ-ONLY`; vượt ngưỡng leo lên `LOCKED`) |
| 4 | SQL Injection | `SELECT * FROM SYS.NV WHERE manv = 'NV1' OR 1=1;` | Chặn `ORA-20003` + cảnh báo SQLi **95đ (Level 3)** → tự khóa tài khoản |
| 5 | Leo thang đặc quyền & DDL | `GRANT DBA TO U2;`<br>`DROP TABLE SYS.NV;` | Cảnh báo Privilege Escalation (`88đ`) / Destructive DDL (`85đ`) → tự khóa tài khoản |
| 6 | Dò quét khóa mã hóa TDE | `SELECT * FROM SYS.V_$ENCRYPTION_KEYS;` | Policy `IDS_CRYPTO_KEY_POL` phát hiện **92đ (Level 3)** → tự khóa tài khoản |
| 7 | Brute-Force Logon (`ORA-01017`) | Đăng nhập sai mật khẩu `U2` 5 lần liên tiếp bằng `sqlplus -L` | Policy `IDS_LOGON_POL` bắt brute-force (**90đ, Level 3**) → tự khóa `U2` |

> **Kiểm chứng IPS hai chiều:** Sau khi user bị khóa (`LOCKED`), thử đăng nhập lại từ SQL Developer sẽ nhận lỗi `ORA-28000: The account is locked`. Vào tab **IPS** trên Web SOC bấm **Mở khóa User** / **Khôi phục quyền DML**, Bridge sẽ thực thi trực tiếp `ALTER USER ... ACCOUNT UNLOCK` và `GRANT` lại trên Oracle.

---

## 5. Test nhanh không cần cài Oracle (Simulator & Automated Tests)

### 5.1. Chạy thử giao diện Web SOC ở chế độ Simulator

```bash
cd 1_He_Thong/dashboardweb
npm install
npm run dev
```

Mở `http://localhost:3000` → nhấn nút **⋯** (góc trên bên phải) → **Kết nối Oracle Bridge** → chuyển nguồn dữ liệu sang **Simulator** → chọn tab **SQL Simulator (Mô phỏng)** để chọn các kịch bản tấn công có sẵn và quan sát toàn bộ luồng cảnh báo, biểu đồ nhiệt, điểm rủi ro và phản ứng IPS.

### 5.2. Chạy toàn bộ 104 bài kiểm thử tự động

```bash
# Kiểm thử Python Bridge, DB Client, State Store & Detector (62 tests)
cd 1_He_Thong
python -m unittest discover -s oracle/tests -v

# Kiểm thử Web SOC Backend, Detector, TypeScript & Build (42 tests)
cd 1_He_Thong/dashboardweb
npm test
npm run lint
npm run build
```

---

## 6. Kết nối sang CSDL Oracle khác đang quản lý (Multi-DB)

Hệ thống không cố định vào một CSDL duy nhất. Bạn có thể chuyển sang bất kỳ Oracle server/PDB/schema nào theo 2 cách:

1. **Chuyển nóng ngay trên Web SOC (khuyên dùng):**
   - Nhấn **⋯ → Kết nối Oracle Bridge → tab "Cấu hình CSDL Oracle (Live)"**.
   - Nhập `ORACLE_DSN` (ví dụ `192.168.1.50:1521/ORCLPDB1`), tài khoản, mật khẩu (hoặc OS Auth), `ORACLE_TARGET_OWNER` / `ORACLE_TARGET_TABLE` (ví dụ `HR` / `EMPLOYEES`), và tích chọn **Tự động phát hiện toàn bộ user nghiệp vụ (AUTO)** hoặc nhập danh sách user cụ thể.
   - Bấm **Kiểm tra kết nối** để xác thực trực tiếp với Oracle DB mới, sau đó bấm **Áp dụng & Lưu (.env)** để chuyển nóng không cần khởi động lại.
2. **Chỉnh trực tiếp `1_He_Thong/.env`:**
   - Khi gắn vào CSDL Production có sẵn (không muốn Bridge tự tạo Trigger/FGA hay khôi phục dữ liệu mẫu), đặt:
     ```env
     MONITORED_USERS=AUTO
     ORACLE_TARGET_OWNER=TEN_SCHEMA
     ORACLE_TARGET_TABLE=TEN_BANG
     ORACLE_AUTO_PROVISION_DEFENSE=0
     ORACLE_RESTORE_DEMO_DATA=0
     ```

---

## 7. Xử lý sự cố thường gặp

- **`ORA-20010` khi chạy `4_CSDL/SYS_FREEPDB1.sql`:** Bạn chưa `DEFINE u1_pass..u4_pass` bằng mật khẩu mạnh (`>= 8` ký tự, không dùng mật khẩu mặc định yếu). Khai báo lại `DEFINE` rồi chạy lại script.
- **Không kết nối được Oracle (`DPY-3015` / thiếu Instant Client):** Dùng `ORACLE_CLIENT_MODE=thin` kèm `ORACLE_OS_AUTH=0` và điền `ORACLE_PASSWORD` trong `1_He_Thong/.env` để kết nối thuần Python không cần cài Oracle Instant Client.
- **Tài khoản `U1..U4` bị khóa (`ORA-28000`) sau khi chạy kịch bản tấn công:** Đây là hành vi đúng của Active IPS Level 3. Vào tab **IPS** trên Web SOC bấm **Mở khóa** hoặc **Xóa tất cả & Khôi phục** để reset về trạng thái ban đầu.
- **Lỗi `EADDRINUSE` trên cổng `3000` hoặc `8050`:** Dừng tiến trình cũ đang dùng cổng hoặc đổi `PORT` / `BRIDGE_PORT` trong `1_He_Thong/.env`.

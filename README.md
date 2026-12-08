# Oracle DB-IDS & Active IPS (SOC Monitoring System)

Hệ thống giám sát an toàn cơ sở dữ liệu Oracle theo kiến trúc **Defense-in-Depth** (Unified Audit Trail + DBMS_FGA + Honeytoken + Autonomous Trigger + Active IPS L0–L3), hỗ trợ kết nối và chuyển đổi linh hoạt sang bất kỳ CSDL Oracle nào đang quản trị.

## Cấu trúc thư mục

```text
sqloracle/
├── 1_He_Thong/                     # Mã nguồn & cấu hình chạy hệ thống
│   ├── CHAY_HE_THONG.bat           # Khởi động nhanh Web SOC (3000) + Oracle Bridge (8050)
│   ├── .env.example                # Mẫu cấu hình duy nhất cho Oracle DB, Bridge & Web SOC
│   ├── HUONG_DAN_DEMO.md           # Kịch bản vận hành & demo chi tiết
│   ├── README.md                   # Tài liệu kỹ thuật hệ thống
│   ├── oracle/                     # Python Oracle Live Telemetry & Active IPS Bridge
│   ├── dashboardweb/               # Web SOC Dashboard (React + Vite + Express + TypeScript)
│   └── shared/                     # Chính sách phát hiện dùng chung (detection_policy.json)
├── 2_Bao_Cao/                      # Tài liệu báo cáo, đề cương & hình minh họa
├── 3_Slide/                        # Slide thuyết trình & kịch bản Q&A
└── 4_CSDL/                         # Script SQL khởi tạo phòng thủ & kịch bản tấn công mẫu
    ├── SYS_FREEPDB1.sql            # Khởi tạo schema mẫu, Trigger, FGA, Unified Audit
    └── DEMO_ATTACKS.sql            # Bộ kịch bản kiểm thử tấn công/phòng thủ trên SQL Developer
```

## Khởi động nhanh

1. Tạo file cấu hình `1_He_Thong/.env` từ `1_He_Thong/.env.example` (nếu chưa có).
2. Chạy `1_He_Thong/CHAY_HE_THONG.bat` (hoặc chạy riêng `1_He_Thong/oracle/run_bridge.bat` và `1_He_Thong/dashboardweb/run_dashboard.bat`).
3. Mở giao diện SOC Dashboard tại `http://localhost:3000`.

## Chuyển đổi sang CSDL Oracle khác (Multi-DB / Production Ready)

Hệ thống không cố định vào một CSDL duy nhất. Bạn có thể chuyển sang bất kỳ máy chủ/PDB/Schema Oracle nào qua:

- **Giao diện Web SOC**: Nhấn **⋯ → Kết nối Oracle Bridge → tab "Cấu hình CSDL Oracle (Live)"**, điền `ORACLE_DSN`, tài khoản, schema/bảng mục tiêu, chế độ user (`AUTO` hoặc danh sách cụ thể), bấm **Kiểm tra kết nối** rồi **Áp dụng & Lưu (.env)**.
- **File cấu hình `1_He_Thong/.env`**: Chỉnh `ORACLE_DSN`, `ORACLE_USER`, `ORACLE_PASSWORD` (hoặc `ORACLE_OS_AUTH=1`), `MONITORED_USERS` (`AUTO` để tự nhận tất cả user nghiệp vụ), `ORACLE_TARGET_OWNER`, `ORACLE_TARGET_TABLE`, `ORACLE_AUTO_PROVISION_DEFENSE=0` (chế độ chỉ đọc khi gắn vào CSDL Production), `ORACLE_RESTORE_DEMO_DATA=0`.

## Kiểm thử tự động

```powershell
# Kiểm thử Python Bridge & Detector
cd 1_He_Thong
python -m unittest discover -s oracle/tests -v

# Kiểm thử Web SOC Server, Detector & TypeScript
cd 1_He_Thong/dashboardweb
npm test
npm run lint
npm run build
```

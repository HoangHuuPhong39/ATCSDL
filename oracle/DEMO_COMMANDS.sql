-- =================================================================================
-- KỊCH BẢN DEMO TỔNG HỢP: HỆ THỐNG AN TOÀN CSDL & PHÁT HIỆN XÂM NHẬP (ORACLE 23ai DB-IDS)
-- Hướng dẫn: Mở Oracle SQL Developer (kết nối bằng U1 hoặc U2) và Web Dashboard
-- tại địa chỉ http://localhost:3000 để quan sát trực quan từng cấp độ phản ứng.
-- =================================================================================

-- [CHUẨN BỊ TRƯỚC MỖI KỊCH BẢN TRÊN WEB DASHBOARD]
-- 1. Trên giao diện http://localhost:3000, bấm nút "Xóa lịch sử & Reset Risk Score".
-- 2. Đảm bảo U1 / U2 đang ở trạng thái "OPEN" và quyền "FULL DML" (nếu đang khóa hoặc
--    Read-Only, bấm nút "Mở khóa User" và "Khôi phục quyền DML (Grant Full)").


-- =================================================================================
-- TEST 1: TRIGGER NỘI SINH CHẶN GIAN LẬN TỨC THỜI (SYS.TRG_PROTECT_NV)
-- Mục tiêu: Chứng minh cơ chế phòng vệ tầng dữ liệu chặn đứng hành vi xóa nhân viên
-- hoặc tự ý nâng lương > 50%, đồng thời ghi vết bằng PRAGMA AUTONOMOUS_TRANSACTION
-- ngay cả khi câu lệnh giao dịch chính bị Rollback.
-- Kết nối thực hiện: U1 (dùng mật khẩu đã cấu hình khi chạy SYS_FREEPDB1.sql)
-- =================================================================================

-- 1.1. Thử cập nhật lương hợp lệ (tăng <= 50%: từ 900 lên 1000) -> THÀNH CÔNG
UPDATE SYS.NV SET luong = 1000 WHERE manv = 'NV1';
ROLLBACK;

-- 1.2. Gian lận tăng lương vượt ngưỡng > 50% (từ 900 lên 5000)
-- -> BỊ TRIGGER CHẶN TỨC THỜI (ORA-20002) & Ghi vào bảng SYS.IDS_TRIGGER_ALERTS
UPDATE SYS.NV SET luong = 5000 WHERE manv = 'NV1';

-- 1.3. Cố tình xóa trái phép dữ liệu nhân viên
-- -> BỊ TRIGGER CHẶN TỨC THỜI (ORA-20001) & Ghi vào bảng SYS.IDS_TRIGGER_ALERTS
DELETE FROM SYS.NV WHERE manv = 'NV2';

-- -> Sau khi chạy 1.2 & 1.3: Bấm "Làm mới dữ liệu (Flush Audit)" trên Dashboard.
--    Quan sát bảng "Hành vi bị chặn tức thời bởi Database Trigger" và Risk Score tăng lên Level 2 (Read-Only)!


-- =================================================================================
-- TEST 2: KIỂM TOÁN MỊN (DBMS_FGA) & CHẠM BẪY DỮ LIỆU HONEYTOKEN (NV_TRAP)
-- Mục tiêu:
--   - Bước 2A: Kiểm chứng FGA_HIGH_SALARY_ACCESS (Cảnh báo Level 1: Risk Score = 35;
--     giám sát cột LUONG, CMND trên toàn bộ nhân viên với audit_condition => NULL,
--     nên truy vấn chạm LUONG/CMND trên NV1 hay NV3 đều kích hoạt FGA, còn truy vấn
--     chỉ lấy manv, hoten, gioitinh thì không kích hoạt)
--   - Bước 2B: Kiểm chứng bẫy Honeytoken FGA_HONEYTOKEN_TRAP (Phản ứng Level 3:
--     Risk Score = 95 -> Tự động KHÓA TÀI KHOẢN & NGẮT KẾT NỐI tức thời)
-- Kết nối thực hiện: U1 (dùng mật khẩu đã cấu hình khi chạy SYS_FREEPDB1.sql)
-- =================================================================================

-- [Bước 2A - Level 1 Warning] Truy vấn thông thường chỉ chọn các cột không nhạy cảm (manv, hoten, gioitinh)
-- -> Không chạm tới LUONG hoặc CMND nên không kích hoạt FGA_HIGH_SALARY_ACCESS
SELECT manv, hoten, gioitinh FROM SYS.NV WHERE manv = 'NV1';

-- [Bước 2A - Level 1 Warning] Truy vấn vào cột nhạy cảm (LUONG, CMND) trên nhân viên bất kỳ (VD: NV1 hoặc NV3)
-- -> Kích hoạt FGA_HIGH_SALARY_ACCESS (audit_condition => NULL) -> Dashboard báo Risk Score = 35 (Level 1: Monitor)
SELECT manv, hoten, luong, cmnd FROM SYS.NV WHERE manv = 'NV3';

-- [Bước 2B - Level 3 Full Isolation] Kẻ tấn công dò quét/dump trúng bản ghi bẫy Honeytoken (NV_TRAP)
-- -> Kích hoạt FGA_HONEYTOKEN_TRAP -> Risk Score vọt lên 95/100 (Level 3: CRITICAL)
-- -> IPS tự động thực thi ALTER USER U1 ACCOUNT LOCK và KILL SESSION!
SELECT * FROM SYS.NV WHERE manv = 'NV_TRAP';

-- -> Bấm "Làm mới dữ liệu (Flush Audit)" trên Dashboard để xem sự kiện trong mục
--    "Bẫy FGA & Honeytoken" và thông báo tự động khóa tài khoản U1!


-- =================================================================================
-- TEST 3: TẤN CÔNG SUY DIỄN THỐNG KÊ (STATISTICAL INFERENCE / TRACKER ATTACK)
--         & PHẢN ỨNG HẠ QUYỀN TẠM THỜI (LEVEL 2: PRIVILEGE CONTAINMENT -> READ-ONLY)
-- Mục tiêu: Kẻ tấn công không truy vấn trực tiếp từng dòng mà dùng >= 3 câu lệnh hàm
-- thống kê (COUNT, SUM, AVG, MAX, MIN) với mệnh đề WHERE biến thiên để suy diễn lương
-- của nhân viên "Le Van C" (NV3).
-- Hệ thống sẽ chấm Risk Score = 65 (Level 2 - HIGH) và tự động thu hồi quyền DML
-- (REVOKE INSERT, UPDATE, DELETE ON SYS.NV FROM U1), đẩy U1 về chế độ READ-ONLY!
-- Kết nối thực hiện: U1 (Trước khi chạy, nhớ bấm "Mở khóa User" & "Khôi phục quyền DML" trên Dashboard)
-- =================================================================================

-- 3.1. Chạy liên tiếp 4 truy vấn thống kê qua SYS.NV_SAFE_VIEW (hoặc kèm điều kiện WHERE luong < 5000)
--      để loại trừ bản ghi bẫy NV_TRAP (tránh kích hoạt nhầm chặn tức thời ORA-20003) và minh họa SDB Inference:
SELECT COUNT(*), AVG(luong) FROM SYS.NV_SAFE_VIEW WHERE gioitinh = 'Nam';

SELECT SUM(luong), MAX(luong) FROM SYS.NV_SAFE_VIEW WHERE gioitinh = 'Nam' AND luong < 5000;

SELECT COUNT(*), SUM(luong) FROM SYS.NV_SAFE_VIEW WHERE gioitinh = 'Nam' AND manv != 'NV1' AND luong < 5000;

SELECT AVG(luong), MIN(luong) FROM SYS.NV_SAFE_VIEW WHERE luong >= 1000 AND luong < 5000;

-- 3.2. Bấm "Làm mới dữ liệu (Flush Audit)" trên Web Dashboard:
--      -> Cảnh báo "Statistical Inference Attack (Tấn công suy diễn thống kê)" xuất hiện!
--      -> Risk Score của U1 = 65/100 -> Kích hoạt Level 2 (Privilege Containment):
--         Chế độ quyền của U1 tự động chuyển từ "FULL DML" sang "READ-ONLY (Chỉ SELECT)"!

-- 3.3. Kiểm chứng chế độ Read-Only ngay trên phiên của U1:
-- Lệnh SELECT vẫn hoạt động bình thường (không gây gián đoạn đọc dữ liệu):
SELECT manv, hoten, gioitinh FROM SYS.NV WHERE manv = 'NV1';

-- Nhưng mọi lệnh sửa/thêm/xóa (UPDATE/INSERT/DELETE) ngay lập tức bị từ chối quyền (ORA-01031):
UPDATE SYS.NV SET hoten = 'Nguyen Van A (Edited)' WHERE manv = 'NV1';


-- =================================================================================
-- TEST 4: TẤN CÔNG SQL INJECTION & LEO THANG ĐẶC QUYỀN (LEVEL 3: FULL ISOLATION)
-- Mục tiêu: Phát hiện payload SQL Injection kinh điển (OR 1=1, UNION SELECT, --)
-- và hành vi cố tình tạo user cửa hậu / cấp quyền trái phép (ids_priv_abuse_pol).
-- Kết nối thực hiện: U1 (Nhớ bấm "Khôi phục quyền DML" hoặc "Xóa lịch sử" trước khi test)
-- =================================================================================

-- 4.1. Thực thi câu lệnh chứa mẫu tấn công SQL Injection vượt qua xác thực:
SELECT * FROM SYS.NV WHERE manv = 'NV1' OR 1=1 --;

-- 4.2. Hoặc tấn công UNION SELECT nhằm trích xuất tài khoản hệ thống:
SELECT manv, hoten FROM SYS.NV WHERE manv = 'NV1' UNION SELECT username, account_status FROM all_users;

-- 4.3. Hoặc cố tình leo thang đặc quyền / tạo tài khoản Backdoor (bị bắt bởi ids_priv_abuse_pol):
CREATE USER backdoor_hacker IDENTIFIED BY Hacker123;
GRANT DBA TO U2;

-- -> Bấm "Làm mới dữ liệu (Flush Audit)" trên Dashboard:
--    Hệ thống phát hiện SQL Injection / Privilege Escalation (Risk Score >= 85, Level 3)
--    và tự động KHÓA TÀI KHOẢN U1 + NGẮT KẾT NỐI tức thời!


-- =================================================================================
-- TEST 5: TẤN CÔNG VÉT CẠN MẬT KHẨU (BRUTE-FORCE LOGON - ORA-01017)
-- Mục tiêu: Thử đăng nhập sai mật khẩu vào tài khoản U2 (trong cửa sổ 15 phút):
--   - Từ Trusted Host của U2 (WORKSTATION-FIN02 hoặc LAPTOP-R03ORTGV): cần >= 5 lần
--     liên tiếp để kích hoạt Policy IDS_LOGON_POL (RETURN_CODE = 1017), chấm Risk Score = 90
--     (Level 3 - CRITICAL) và tự động khóa tài khoản U2.
--   - Từ External / Untrusted Host (host lạ ngoài baseline): từ >= 3 lần liên tiếp đã
--     kích hoạt cảnh báo với Risk Score = 70 (Level 2 - HIGH) kèm cờ Anti-DoS
--     (auto_lock_exempt = True), KHÔNG tự động khóa U2 để tránh kẻ xấu lợi dụng DoS.
-- =================================================================================

-- Cách 1: Trong SQL Developer trên Trusted Host (LAPTOP-R03ORTGV / WORKSTATION-FIN02),
--         bấm chuột phải vào kết nối U2 -> Properties -> Nhập sai mật khẩu và bấm
--         "Test" hoặc "Connect" liên tiếp 5 lần (báo lỗi ORA-01017).
-- Cách 2: Hoặc mở Command Prompt / Terminal trên Trusted Host và chạy 5 lệnh SQL*Plus
--         đăng nhập sai liên tiếp sau:
--   sqlplus -L U2/SaiMatKhau_Lan1@localhost:1521/FREEPDB1
--   sqlplus -L U2/SaiMatKhau_Lan2@localhost:1521/FREEPDB1
--   sqlplus -L U2/SaiMatKhau_Lan3@localhost:1521/FREEPDB1
--   sqlplus -L U2/SaiMatKhau_Lan4@localhost:1521/FREEPDB1
--   sqlplus -L U2/SaiMatKhau_Lan5@localhost:1521/FREEPDB1

-- -> Quan sát trên Dashboard (http://localhost:3000):
--    - Nếu chạy từ Trusted Host (>= 5 lần): Cảnh báo "Brute-Force Logon (ORA-01017)"
--      xuất hiện với Risk Score của U2 = 90/100 (Level 3 - CRITICAL) và U2 tự động LOCKED!
--    - Nếu chạy từ External / Untrusted Host (>= 3 lần): Risk Score = 70/100 (Level 2 - HIGH),
--      kích hoạt cơ chế Anti-DoS (auto_lock_exempt = True, miễn tự động khóa tài khoản).


-- =================================================================================
-- TEST 6: DÒ QUÉT KHÓA MÃ HÓA TDE & GÓI MẬT MÃ (ids_crypto_key_pol - LEVEL 3: CRITICAL)
-- Mục tiêu: Phát hiện hành vi truy cập trái phép kho khóa mã hóa (V$ENCRYPTION_KEYS,
-- V$ENCRYPTION_WALLET, SYS.ENC$) hoặc gọi gói mật mã DBMS_CRYPTO thông qua Unified Audit
-- Policy ids_crypto_key_pol và bộ phát hiện Crypto Key Access (Risk Score = 92).
-- Kết nối thực hiện: U1 (dùng mật khẩu đã cấu hình khi chạy SYS_FREEPDB1.sql;
--                   nhớ mở khóa & reset lịch sử trên Dashboard trước khi test)
-- =================================================================================

-- 6.1. Dò quét trực tiếp bảng/view chứa khóa mã hóa TDE:
SELECT * FROM SYS.V_$ENCRYPTION_KEYS;
SELECT * FROM V$ENCRYPTION_KEYS;

-- 6.2. Hoặc gọi gián tiếp gói mật mã DBMS_CRYPTO (không bị bỏ qua dù dùng FROM DUAL):
SELECT DBMS_CRYPTO.HASH(UTL_I18N.STRING_TO_RAW('probe_secret', 'AL32UTF8'), 2) FROM DUAL;

-- -> Bấm "Làm mới dữ liệu (Flush Audit)" trên Dashboard (http://localhost:3000):
--    Hệ thống ghi nhận sự kiện từ policy IDS_CRYPTO_KEY_POL, phát cảnh báo CRITICAL
--    "Unauthorized Encryption Key Access" (Risk Score = 92, Level 3) và tự động KHÓA U1!

-- ============================================================================
-- KỊCH BẢN DEMO TẤN CÔNG & PHÒNG THỦ CSDL ORACLE 23ai/26ai (DB-IDS / IPS)
-- Kết nối SQL Developer bằng User U1 (U1@123) hoặc U2 (U2@123) | SYS (SYS@123456)
-- Trước mỗi bài test lớn: Reset / Mở khóa / Khôi phục FULL DML trên Dashboard
-- ============================================================================

--0. Test truy vấn hợp lệ (Baseline - Không báo giả):
SELECT manv, hoten, gioitinh FROM SYS.NV WHERE manv = 'NV1';
--> Thực thi bình thường, Dashboard giữ nguyên Risk Score = 0 (Level 0: Normal).

--1. Test Trigger chặn tức thời (ORA-20002 / ORA-20001 / ORA-20004):
UPDATE SYS.NV SET luong = 5000 WHERE manv = 'NV1';
DELETE FROM SYS.NV WHERE manv = 'NV2';
UPDATE SYS.NV SET cmnd = '001999999999' WHERE manv = 'NV1';
--> Oracle chặn ngay lập tức (Autonomous Transaction) và Bridge đồng bộ sang tab Triggers / Alerts (Level 2 -> Tự động hạ quyền READ-ONLY).

--2. Test FGA giám sát cột nhạy cảm (LUONG / CMND) & Bẫy Honeytoken (ORA-20003):
SELECT manv, hoten, luong, cmnd FROM SYS.NV WHERE manv = 'NV3';
--> Kích hoạt FGA_HIGH_SALARY_ACCESS: Level 1 Monitor (Risk Score = 35).

SELECT * FROM SYS.NV WHERE manv = 'NV_TRAP';
--> Kích hoạt FGA_HONEYTOKEN_TRAP (ORA-20003): Risk Score >= 95 (Level 3 CRITICAL) -> IPS tự động KHÓA tài khoản U1 (đăng nhập lại sẽ báo ORA-28000).

--3. Test Suy diễn thống kê SDB (Count-based / Tracker / Linear System):
--(Đảm bảo đã bấm "Mở khóa User" & "Khôi phục quyền DML" cho U1 trước khi chạy)
SELECT COUNT(*), AVG(luong) FROM SYS.NV_SAFE_VIEW WHERE gioitinh = 'Nam';
SELECT SUM(luong), MAX(luong) FROM SYS.NV_SAFE_VIEW WHERE gioitinh = 'Nam' AND luong < 5000;
SELECT COUNT(*), SUM(luong) FROM SYS.NV_SAFE_VIEW WHERE gioitinh = 'Nam' AND manv != 'NV1' AND luong < 5000;
SELECT SUM(luong) FROM SYS.NV_SAFE_VIEW WHERE manv IN ('NV1', 'NV2');
--> Phát hiện SDB Inference / Tracker / Linear System (72-78đ -> Hạ quyền READ-ONLY; chạy dồn 4 câu cộng điểm FGA leo lên Level 3 LOCKED).

UPDATE SYS.NV SET hoten = 'Test ReadOnly' WHERE manv = 'NV1';
--> Khi U1 ở chế độ READ-ONLY, SELECT vẫn bình thường nhưng lệnh UPDATE/DELETE bị từ chối với lỗi ORA-01031.

--4. Test tấn công SQL Injection (OR 1=1 / UNION SELECT):
SELECT * FROM SYS.NV WHERE manv = 'NV1' OR 1=1;
SELECT manv, hoten FROM SYS.NV WHERE manv = 'NV1' UNION SELECT username, account_status FROM all_users;
--> Phát hiện SQL Injection (Risk Score = 95, Level 3 CRITICAL) -> Chặn tức thời ORA-20003 & IPS tự động KHÓA tài khoản.

--5. Test Leo thang đặc quyền & Phá hoại DDL (Privilege Escalation / DDL Abuse):
GRANT DBA TO U2;
CREATE USER backdoor_hacker IDENTIFIED BY "Hacker#2026";
DROP TABLE SYS.NV;
--> Phát hiện Privilege Escalation (88đ) / Destructive DDL (85đ) -> Level 3 CRITICAL -> IPS tự động KHÓA tài khoản.

--6. Test Dò quét khóa mã hóa TDE & Gói mật mã (Crypto Key Probe - chạy bằng U2 hoặc U1):
SELECT * FROM SYS.V_$ENCRYPTION_KEYS;
SELECT DBMS_CRYPTO.HASH(UTL_I18N.STRING_TO_RAW('probe_secret', 'AL32UTF8'), 2) FROM DUAL;
--> Policy IDS_CRYPTO_KEY_POL phát hiện Unauthorized Encryption Key Access (92đ, Level 3 CRITICAL) -> IPS tự động KHÓA tài khoản.

--7. Test Vét cạn mật khẩu Brute-Force Logon (ORA-01017 - chạy 5 lệnh sau trên CMD / Terminal):
-- sqlplus -L U2/SaiMatKhau1@localhost:1521/FREEPDB1
-- sqlplus -L U2/SaiMatKhau2@localhost:1521/FREEPDB1
-- sqlplus -L U2/SaiMatKhau3@localhost:1521/FREEPDB1
-- sqlplus -L U2/SaiMatKhau4@localhost:1521/FREEPDB1
-- sqlplus -L U2/SaiMatKhau5@localhost:1521/FREEPDB1
--> Policy IDS_LOGON_POL bắt >= 5 lần đăng nhập sai ORA-01017 trong 15 phút (90đ, Level 3 CRITICAL) -> IPS tự động KHÓA tài khoản U2.

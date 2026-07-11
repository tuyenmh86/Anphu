import subprocess
import requests
import sys
import json
import io
import csv
import os
import time
import types
import socket
import platform
import sqlite3
import tkinter as tk
from tkinter import messagebox, ttk
from datetime import datetime
import uuid
import psutil
import threading
from queue import Queue
import openpyxl
import winreg

# Thêm đường dẫn Desktop vào hệ thống để Python ưu tiên tìm kiếm
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
try:
    from docx import Document
    from docx.shared import Pt, Inches  # FIXED: Đã bổ sung Inches vào đây
    from docx.enum.text import WD_ALIGN_PARAGRAPH
except ImportError:
    print("Vẫn lỗi: Hãy chạy lệnh 'pip install python-docx' in CMD.")

detected_risks = []
scanner_instance = None

# --- TỰ ĐỘNG TẢI THƯ VIỆN PDFPIG CHO PYTHON CLR/NET ---
PDFPIG_DLL_PATH = os.path.join(os.environ.get('TEMP', ''), 'UglyToad.PdfPig.dll')

def ensure_pdfpig_dll():
    if not os.path.exists(PDFPIG_DLL_PATH):
        try:
            import clr
        except ImportError:
            pass
        try:
            package_url = "https://www.nuget.org/api/v2/package/UglyToad.PdfPig/0.1.8"
            zip_path = os.path.join(os.environ.get('TEMP', ''), 'pdfpig.zip')
            res = requests.get(package_url, timeout=15)
            if res.status_code == 200:
                with open(zip_path, 'wb') as f:
                    f.write(res.content)
                import zipfile
                with zipfile.ZipFile(zip_path, 'r') as zip_ref:
                    for member in zip_ref.namelist():
                        if member in ["lib/net45/UglyToad.PdfPig.dll", "lib/net47/UglyToad.PdfPig.dll"]:
                            source = zip_ref.open(member)
                            target = open(PDFPIG_DLL_PATH, "wb")
                            with source, target:
                                target.write(source.read())
                            break
                if os.path.exists(zip_path): os.remove(zip_path)
        except Exception as e:
            print(f"Không thể tải thư viện PDFPig bổ trợ: {e}")

threading.Thread(target=ensure_pdfpig_dll, daemon=True).start()


def load_blacklist_from_sheets(sheet_url):
    blacklist = {}
    try:
        base_url = sheet_url.split('/edit')[0]
        gid = "218817020" 
        csv_url = f"{base_url}/export?format=csv&gid={gid}"
        response = requests.get(csv_url, timeout=10)
        response.encoding = 'utf-8'
        if response.status_code == 200:
            f = io.StringIO(response.text)
            reader = csv.reader(f)
            next(reader)
            for row in reader:
                if len(row) >= 4:
                    name = row[0].strip()
                    if name:
                        blacklist[name] = {
                            "cve": row[1].strip(),
                            "cvss": row[2].strip(),
                            "risk_expr": row[3].strip()
                        }
    except: pass
    return blacklist


def is_version_at_risk(current_v, risk_expr):
    import re
    try:
        if not risk_expr or str(risk_expr).lower() == "all": return True
        if not current_v: return False
        
        match = re.search(r"([<>=]+)\s*([0-9.]+)", str(risk_expr))
        if not match: return False
        operator, target_v = match.groups()
        
        def parse_version(v_str):
            numbers = re.findall(r'\d+', str(v_str))
            return tuple(map(int, numbers))

        v_curr = parse_version(current_v)
        v_targ = parse_version(target_v)
        
        if not v_curr or not v_targ: return False

        max_len = max(len(v_curr), len(v_targ))
        v_curr += (0,) * (max_len - len(v_curr))
        v_targ += (0,) * (max_len - len(v_targ))

        if operator == "<": return v_curr < v_targ
        if operator == "<=": return v_curr <= v_targ
        if operator == "==": return v_curr == v_targ
        
    except Exception as e:
        print(f"Lỗi logic kiểm tra phiên bản: {e}")
        return False
    return False


class SystemHardwareScanner:
    def get_mac_address(self):
        try:
            mac_hex = iter(hex(uuid.getnode())[2:].zfill(12))
            return "-".join(["".join([a, b]) for a, b in zip(mac_hex, mac_hex)]).upper()
        except: return "Unknown MAC"

    def get_physical_printers(self):
        try:
            cmd = 'wmic printer where "Local=True" get Name'
            output = subprocess.check_output(cmd, shell=True).decode('utf-8', errors='ignore').strip()
            lines = output.splitlines()
            virtual_keywords = ['pdf', 'onenote', 'microsoft', 'fax', 'document writer', 'root print', 'print to']
            printers = [line.strip() for line in lines[1:] if line.strip() and not any(kw in line.lower() for kw in virtual_keywords)]
            return ", ".join(printers) if printers else "Không phát hiện máy in vật lý"
        except: return "Lỗi rà soát máy in"

    def get_cpu_info(self):
        try:
            output = subprocess.check_output("wmic cpu get name", shell=True).decode('utf-8', errors='ignore')
            lines = [line.strip() for line in output.splitlines() if line.strip() and "Name" not in line]
            if lines: return lines[0]
            return platform.processor()
        except Exception: return "Unknown CPU"

    def get_ram_info(self):
        try:
            ram_gb = round(psutil.virtual_memory().total / (1024**3), 2)
            return f"{ram_gb} GB" 
        except Exception as e: return f"Error RAM: {str(e)}"

    def get_serial_number(self):
        try:
            output = subprocess.check_output("wmic bios get serialnumber", shell=True).decode('utf-8', errors='ignore')
            lines = [line.strip() for line in output.splitlines() if line.strip()]
            if len(lines) > 1: return lines[1]
            return "N/A"
        except: return "Unknown SN"

    def get_manufacturer(self):
        try:
            output = subprocess.check_output("wmic computersystem get manufacturer", shell=True).decode('utf-8', errors='ignore')
            lines = [line.strip() for line in output.splitlines() if line.strip() and "Manufacturer" not in line]
            return lines[0] if lines else "N/A"
        except: return "N/A"

    def get_system_model(self):
        try:
            output = subprocess.check_output("wmic computersystem get model", shell=True).decode('utf-8', errors='ignore')
            lines = [line.strip() for line in output.splitlines() if line.strip()]
            return lines[1] if len(lines) > 1 else "Unknown Model"
        except: return "Error getting Model"

    def get_disk_info(self):
        try:
            output = subprocess.check_output("wmic diskdrive get model,size", shell=True).decode('utf-8').strip()
            lines = output.splitlines()
            disks = []
            for line in lines[1:]:
                parts = line.rsplit(None, 1)
                if len(parts) == 2:
                    size_gb = round(int(parts[1].strip()) / (1024**3), 2)
                    disks.append(f"{parts[0].strip()} ({size_gb} GB)")
            return " | ".join(disks)
        except: return "Unknown Disk"

    def get_processor(self):
        try:
            output = subprocess.check_output("wmic cpu get name", shell=True).decode('utf-8', errors='ignore')
            lines = [line.strip() for line in output.splitlines() if line.strip()]
            return lines[1] if len(lines) > 1 else "Unknown Processor"
        except: return "Error getting Processor"

    def scan(self):
        hostname = socket.gethostname()
        return {
            "scan_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "hostname": hostname,
            "ip_address": socket.gethostbyname(hostname),
            "mac_address": self.get_mac_address(),
            "physical_printers": self.get_physical_printers(),
            "os_version": f"{platform.system()} {platform.release()}",
            "serial_number": self.get_serial_number(),
            "cpu": self.get_cpu_info(),
            "ram": self.get_ram_info(),
            "disk": self.get_disk_info(),
            "Manufacturer":self.get_manufacturer(),
            "System Model": self.get_system_model(),
            "Processor":self.get_processor()
        }


class BrowserSecurityScanner:
    def delete_all_browser_passwords(self):
        user_profile = os.environ.get('USERPROFILE', '')
        appdata = os.environ.get('APPDATA', '')
        chromium_paths = {
            "Chrome": os.path.join(user_profile, r"AppData\Local\Google\Chrome\User Data\Default\Login Data"),
            "Edge": os.path.join(user_profile, r"AppData\Local\Microsoft\Edge\User Data\Default\Login Data"),
            "CocCoc": os.path.join(user_profile, r"AppData\Local\CocCoc\Browser\User Data\Default\Login Data")
        }
        results = []
        for name, path in chromium_paths.items():
            if os.path.exists(path):
                try:
                    os.remove(path)
                    results.append(f"✓ Đã xóa mật khẩu trên {name}.")
                except PermissionError:
                    results.append(f"✗ Lỗi: {name} đang mở. Hãy đóng trình duyệt.")
                except Exception as e:
                    results.append(f"! Lỗi {name}: {str(e)}")

        ff_base_path = os.path.join(appdata, r"Mozilla\Firefox\Profiles")
        if os.path.exists(ff_base_path):
            found_ff = False
            try:
                for profile_dir in os.listdir(ff_base_path):
                    profile_path = os.path.join(ff_base_path, profile_dir)
                    files_to_delete = ["logins.json", "key4.db"]
                    for f_name in files_to_delete:
                        target_file = os.path.join(profile_path, f_name)
                        if os.path.exists(target_file):
                            try:
                                os.remove(target_file)
                                found_ff = True
                            except: pass
                if found_ff: results.append("✓ Đã xóa mật khẩu trên Firefox (Tất cả Profile).")
            except Exception as e: results.append(f"! Lỗi khi xử lý Firefox: {str(e)}")
        return results

    def check_chromium_passwords(self, browser_name, path):
        user_profile = os.environ.get('USERPROFILE', '')
        login_db = os.path.join(user_profile, path, "Default", "Login Data")
        if os.path.exists(login_db):
            try:
                temp_db = f"temp_{browser_name.lower()}"
                subprocess.run(f'copy "{login_db}" "{temp_db}"', shell=True, capture_output=True)
                conn = sqlite3.connect(temp_db); cursor = conn.cursor()
                cursor.execute("SELECT COUNT(*) FROM logins")
                count = cursor.fetchone()[0]
                conn.close(); os.remove(temp_db)
                status_str = f"phát hiện ({count} mật khẩu - đang được lưu trên trình duyệt)" if count > 0 else "An toàn"
                risk_level = "Cao" if count > 0 else "Thấp"
                return {"browser": browser_name, "status": status_str, "level": risk_level, "advice": "Theo quy định về ATTT không được lưu mật khẩu lên trình duyệt"}
            except: return {"browser": browser_name, "status": "Đang mở/Bị khóa", "level": "Trung bình", "advice": "Đóng trình duyệt để quét"}
        return None

    def check_firefox(self):
        ff_path = os.path.join(os.environ.get('APPDATA', ''), "Mozilla", "Firefox", "Profiles")
        if os.path.exists(ff_path):
            try:
                profiles = os.listdir(ff_path)
                for p in profiles:
                    login_file = os.path.join(ff_path, p, "logins.json")
                    if os.path.exists(login_file):
                        return {
                            "browser": "Firefox",
                            "status": "Rủi ro - đang lưu mật khẩu trên trình duyệt",
                            "level": "Cao",
                            "advice": "Theo quy định về ATTT không được lưu mật khẩu lên trình duyệt."
                        }
            except: pass
        return None

    def scan(self):
        results = []
        browsers = [("Chrome", "AppData\\Local\\Google\\Chrome\\User Data"), 
                    ("Edge", "AppData\\Local\\Microsoft\\Edge\\User Data"), 
                    ("CocCoc", "AppData\\Local\\CocCoc\\Browser\\User Data")]
        for name, path in browsers:
            res = self.check_chromium_passwords(name, path)
            if res: results.append(res)
        ff_res = self.check_firefox()
        if ff_res: results.append(ff_res)
        return results


# ========================================================================
# BỘ RÀ SOÁT TÀI LIỆU MẬT (ĐÃ FIX LỖI REGEX)
# ========================================================================
class DocumentSecurityScanner:
    def __init__(self):
        # FIXED: Thay đổi toàn bộ \\p{L} thành \\w để thư viện mặc định 're' hiểu được Unicode tiếng Việt
        self.keywords = [
            "Tuyệt mật", "Tối mật", "BẢN SỐ", 
            "KHÔNG ĐƯỢC SAO, CHỤP", "CHỈ NGƯỜI CÓ TÊN MỚI ĐƯỢC BÓC BÌ", 
            "TÀI LIỆU THU HỒI", "UBND-M", "UBND-TM", "UBND\\.m", "QLBG", 
            "phòng không", "phòng thủ", "đóng quân", "tín ngưỡng", "tôn giáo", 
            "khủng bố", "khu vực phòng thủ", "bảo vệ chủ quyền",
            r"(?<!\w)Mật(?!\w)",  
            r"\.tm(?!\w)"
        ]

    def check_keywords(self, raw_text, is_xml=False):
        import re
        if not raw_text: return ""
        
        clean_text = re.sub(r"<[^>]+>", "", raw_text) if is_xml else raw_text
        clean_text = re.sub(r"\s+", " ", clean_text)
        
        import unicodedata
        clean_text = unicodedata.normalize('NFC', clean_text)
        
        found_kw = []
        for kw in self.keywords:
            kw_norm = unicodedata.normalize('NFC', kw)
            if r"\w" in kw_norm:
                pattern = kw_norm
            else:
                pattern = r"(?<!\w)" + re.escape(kw_norm) + r"(?!\w)"
            
            if re.search(pattern, clean_text, re.IGNORECASE):
                clean_name = kw.replace(r"(?<!\w)", "").replace(r"(?!\w)", "").replace("\\", "")
                found_kw.append(clean_name)
                
        return ", ".join(list(set(found_kw))) if found_kw else ""

    def scan_drives(self, target_drive="C:\\"):
        import zipfile
        found_documents = []
        valid_extensions = [".docx", ".xlsx", ".txt", ".csv", ".pdf"]
        
        file_paths = []
        try:
            for root, dirs, files in os.walk(target_drive):
                if any(x in root.lower() for x in ["\\windows", "\\program files", "\\appdata", "\\local\\history"]): 
                    continue
                for file in files:
                    ext = os.path.splitext(file)[1].lower()
                    if ext in valid_extensions:
                        file_paths.append(os.path.join(root, file))
        except: pass

        for f_path in file_paths:
            matched = ""
            ext = os.path.splitext(f_path)[1].lower()
            try:
                if ext == ".docx":
                    with zipfile.ZipFile(f_path, 'r') as z:
                        if "word/document.xml" in z.namelist():
                            xml_content = z.read("word/document.xml").decode('utf-8', errors='ignore')
                            matched = self.check_keywords(xml_content, is_xml=True)
                
                elif ext == ".xlsx":
                    with zipfile.ZipFile(f_path, 'r') as z:
                        if "xl/sharedStrings.xml" in z.namelist():
                            xml_content = z.read("xl/sharedStrings.xml").decode('utf-8', errors='ignore')
                            matched = self.check_keywords(xml_content, is_xml=True)
                            
                elif ext in [".txt", ".csv"]:
                    with open(f_path, 'r', encoding='utf-8', errors='ignore') as f:
                        matched = self.check_keywords(f.read(), is_xml=False)
                        
                elif ext == ".pdf":
                    if os.path.exists(PDFPIG_DLL_PATH):
                        ps_cmd = f'''
                        Add-Type -Path "{PDFPIG_DLL_PATH}" -ErrorAction SilentlyContinue
                        $pdf = [UglyToad.PdfPig.PdfDocument]::Open("{f_path}")
                        $text = ""
                        foreach ($page in $pdf.GetPages()) {{ if ($page.Text) {{ $text += $page.Text + "`n" }} }}
                        $pdf.Dispose()
                        Write-Output $text
                        '''
                        proc = subprocess.run(["powershell", "-Command", ps_cmd], capture_output=True, text=True, encoding='utf-8', errors='ignore')
                        if proc.stdout:
                            matched = self.check_keywords(proc.stdout, is_xml=False)
            except: pass

            if matched:
                found_documents.append({
                    "file_name": os.path.basename(f_path),
                    "path": f_path,
                    "keywords": matched,
                    "mtime": datetime.fromtimestamp(os.path.getmtime(f_path)).strftime("%Y-%m-%d %H:%M:%S")
                })
        return found_documents


class SecurityScanner:
    def __init__(self, ho_ten, email, phong_ban, root_window, btn_ref, progress_bar, progress_label):
        self.ho_ten, self.email, self.phong_ban = ho_ten, email, phong_ban
        self.root_window = root_window
        self.btn_ref = btn_ref
        self.progress_bar = progress_bar
        self.progress_label = progress_label
        self.n8n_url = "https://tuyenmh.com/webhook/giamsat-an-ninh-an-phu"
        self.queue = Queue()

    def get_output_dir(self):
        try:
            # Prefer the user's configured Desktop path from registry (handles localized paths)
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders")
            desktop_path, _ = winreg.QueryValueEx(key, "Desktop")
            desktop_path = os.path.expandvars(desktop_path)
        except Exception:
            # Fallback to the default Desktop under the user profile
            desktop_path = os.path.join(os.path.expanduser('~'), 'Desktop')

        output_dir = os.path.join(desktop_path, "ATTT")
        try:
            os.makedirs(output_dir, exist_ok=True)
        except Exception:
            pass
        return output_dir

    def scan_portable_apps(self):
        portable_list = []
        search_paths = [
            os.environ.get('ProgramData'),
            os.path.join(os.environ.get('LocalAppData', ''), 'Programs'),
            os.path.join(os.environ.get('USERPROFILE', ''), 'Downloads')
        ]
        for path in search_paths:
            if path and os.path.exists(path):
                try:
                    for item in os.listdir(path):
                        full_path = os.path.join(path, item)
                        if os.path.isdir(full_path):
                            for file in os.listdir(full_path):
                                if file.lower().endswith(".exe"):
                                    portable_list.append({
                                        "DisplayName": f"{item} (Portable)",
                                        "DisplayVersion": "N/A"
                                    })
                                    break
                except: continue
        return portable_list

    def scan_open_ports(self):
        try:
            output = subprocess.check_output("netstat -ano -p tcp", shell=True, text=True, encoding='utf-8', errors='ignore')
            listening_ports = []
            suspicious_ports = {22, 23, 3389, 445, 1433, 3306, 5432, 6379, 8080}
            port_names = {
                22: "SSH",
                23: "Telnet",
                80: "HTTP",
                443: "HTTPS",
                3389: "RDP",
                445: "SMB",
                1433: "SQL Server",
                3306: "MySQL",
                5432: "PostgreSQL",
                6379: "Redis",
                8080: "HTTP Alt"
            }
            for line in output.splitlines():
                if "LISTENING" not in line.upper():
                    continue
                parts = line.split()
                if len(parts) < 4:
                    continue
                try:
                    port = int(parts[1].rsplit(':', 1)[-1])
                except ValueError:
                    continue
                if port not in listening_ports:
                    listening_ports.append(port)

            results = []
            for port in sorted(listening_ports):
                is_suspicious = port in suspicious_ports
                results.append({
                    "port": port,
                    "service": port_names.get(port, "Unknown"),
                    "warning": "Cảnh báo" if is_suspicious else "Bình thường",
                    "note": "Cổng có thể bị khai thác nếu mở không cần thiết" if is_suspicious else "Cổng đang lắng nghe bình thường"
                })
            return results
        except Exception as e:
            print(f"Lỗi rà soát cổng mở: {e}")
            return []

    def generate_fix_script(self, danger_found):
        try:
            output_dir = self.get_output_dir()
            script_path = os.path.join(output_dir, "ATTT_Fix.bat")
            exclude_keywords = ['java', 'vgca', 'vnpt', 'token', 'itax', 'htkk', 'signature']

            with open(script_path, "w", encoding="utf-8-sig") as f:
                f.write("@echo off\ntitle PHUONG AN VA LOI - AN PHU\nchcp 65001 > nul\n")
                f.write("echo ======================================================\n")
                f.write("echo   HE THONG HO TRO VA LOI TU DONG - PHUONG AN PHU\n")
                f.write("echo ======================================================\n\n")
                for app in danger_found:
                    if any(kw in app.lower() for kw in exclude_keywords):
                        f.write(f"echo [!] Bo qua: {app} (Can xu ly thu cong de tranh loi ky so)\n")
                        continue
                    f.write(f"echo [*] Dang cap nhat: {app}...\n")
                    f.write(f"winget upgrade \"{app}\" --silent --accept-package-agreements --accept-source-agreements || echo [!] Khong tim thay ban cap nhat.\n\n")
                f.write("echo ======================================================\n")
                f.write("echo Hoan tat. Bam phim bat ky de thoat.\npause > nul\n")
            return script_path
        except: return None

    def export_excel(self, data):
        try:
            from openpyxl.styles import Font, PatternFill
            user_info = data.get('user', {})
            hw_data = data.get('system', {})
            software_list = data.get('software', [])
            browser_data = data.get('browsers', [])
            office_info = data.get('office', {})
            network_data = data.get('network', {})

            now = datetime.now()
            file_name = f"Bao_Cao_ATTT_{hw_data.get('hostname', 'Unknown')}_{now.strftime('%d-%m-%Y_%H-%M')}.xlsx"
            wb = openpyxl.Workbook()
            
            ws1 = wb.active; ws1.title = "Thong_Tin_Chung"
            combined_data = {
                "Họ tên": user_info.get('name'), "Phòng ban": user_info.get('dept'), "Email": user_info.get('email'),
                "Hostname": hw_data.get('hostname'), "Địa chỉ MAC": hw_data.get('mac_address'), "Hệ điều hành": hw_data.get('os_version'), "CPU": hw_data.get('cpu'),
                "RAM": hw_data.get('ram'), "Hãng SX": hw_data.get('manufacturer'), "Office": office_info.get('product_name'),
                "Thời gian quét": hw_data.get('scan_date')
            }
            ws1.append(list(combined_data.keys()))
            ws1.append(list(combined_data.values()))
            for cell in ws1[1]:
                cell.font = Font(bold=True); cell.fill = PatternFill(start_color="D3D3D3", fill_type="solid")

            ws2 = wb.create_sheet("Phan_Mem_CVE")
            if software_list:
                ws2.append(["STT", "Tên phần mềm", "Phiên bản", "Mã CVE", "Rủi ro", "Ghi chú"])
                for idx, sw in enumerate(software_list, start=1):
                    ws2.append([idx, sw.get('name'), sw.get('version'), sw.get('cve'), "CÓ" if sw.get('is_danger') else "Không", sw.get('note')])
                for cell in ws2[1]: cell.font = Font(bold=True)

            ws3 = wb.create_sheet("Bao_Mat_Trinh_Duyet")
            ws3.append(["Trình duyệt", "Trạng thái lưu mật khẩu", "Hướng dẫn xử lý"])
            for cell in ws3[1]: cell.font = Font(bold=True); cell.fill = PatternFill(start_color="ADD8E6", fill_type="solid")
            if browser_data:
                for b in browser_data: ws3.append([b.get('browser'), b.get('status'), b.get('advice')])
            else: ws3.append(["Không tìm thấy dữ liệu"])

            ws4 = wb.create_sheet("Cang_Dang_Mo")
            ws4.append(["Cổng", "Dịch vụ", "Cảnh báo", "Ghi chú"])
            for cell in ws4[1]: cell.font = Font(bold=True); cell.fill = PatternFill(start_color="FDE68A", fill_type="solid")
            open_ports = network_data.get('open_ports', [])
            if open_ports:
                for item in open_ports: ws4.append([item.get('port'), item.get('service'), item.get('warning'), item.get('note')])
            else: ws4.append(["Không phát hiện cổng đang mở"])

            for s in wb.worksheets:
                for col in s.columns:
                    max_len = max(len(str(cell.value or '')) for cell in col)
                    s.column_dimensions[col[0].column_letter].width = max_len + 3

            output_dir = self.get_output_dir()
            wb.save(os.path.join(output_dir, file_name))
            return True
        except Exception as e:
            print(f"Lỗi xuất Excel: {e}"); return False

    def get_windows_key(self):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as key:
                value, _ = winreg.QueryValueEx(key, "DigitalProductId")
                hex_data = list(value[52:67])
                digits = "BCDFGHJKMPQRTVWXY2346789"
                decoded_key = ""
                for i in range(24, -1, -1):
                    current = 0
                    for j in range(14, -1, -1):
                        current = current * 256 + hex_data[j]
                        hex_data[j] = current // 24
                        current = current % 24
                    decoded_key = digits[current] + decoded_key
                return "-".join([decoded_key[i:i+5] for i in range(0, len(decoded_key), 5)])
        except: return "N/A"

    def get_office_license_info(self):
        possible_paths = [
            r"C:\Program Files\Microsoft Office\Office16\OSPP.VBS",
            r"C:\Program Files (x86)\Microsoft Office\Office16\OSPP.VBS",
            r"C:\Program Files\Microsoft Office\Office15\OSPP.VBS"
        ]
        ospp_path = next((p for p in possible_paths if os.path.exists(p)), None)
        if not ospp_path: return "Không tìm thấy OSPP.VBS"
        try:
            output = subprocess.check_output(f'cscript "{ospp_path}" /dstatus', shell=True).decode('utf-8', errors='ignore')
            p_key, l_status = "N/A", "N/A"
            for line in output.split('\n'):
                if "Last 5 characters" in line: p_key = line.split(":")[-1].strip()
                if "LICENSE STATUS" in line: l_status = line.split(":")[-1].strip()
            return f"{l_status} (Key: ...-{p_key})"
        except: return "Lỗi truy vấn Office"

    def get_office_version(self):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Office\ClickToRun\Configuration") as key:
                prod_id, _ = winreg.QueryValueEx(key, "ProductReleaseID")
                name = str(prod_id)
                if "2019" in name: return "Microsoft Office 2019"
                if "2021" in name: return "Microsoft Office 2021"
                if "2016" in name: return "Microsoft Office 2016"
                if "O365" in name: return "Microsoft 365"
                return name
        except: return "Không xác định"

    def backup_activation_tokens(self, hw_data):
        import shutil
        try:
            source_path = r"C:\Windows\System32\spp\store\2.0"
            if not os.path.exists(source_path): return "N/A"
            output_dir = self.get_output_dir()
            zip_name = f"Backup_Ban_Quyen_{hw_data.get('hostname', 'Computer')}_{datetime.now().strftime('%d-%m-%Y')}"
            shutil.make_archive(os.path.join(output_dir, zip_name), 'zip', source_path)
            return "Thành công"
        except: return "Lỗi backup"

    def export_docx(self, data):
        try:
            user_info = data.get('user', {})
            hw_data = data.get('system', {})
            software_list = data.get('software', [])
            network_data = data.get('network', {})
            
            off_info = self.get_office_license_info() 
            win_key = self.get_windows_key()
            off_version = self.get_office_version()
            
            doc = Document()
            style = doc.styles['Normal']
            style.font.name = 'Times New Roman'
            style.font.size = Pt(13)
            
            for section in doc.sections:
                section.top_margin = Inches(0.79)
                section.bottom_margin = Inches(0.79)
                section.left_margin = Inches(1.18)
                section.right_margin = Inches(0.59)

            header_table = doc.add_table(rows=1, cols=2)
            left_cell = header_table.rows[0].cells[0].paragraphs[0]
            left_cell.alignment = WD_ALIGN_PARAGRAPH.CENTER
            left_cell.add_run("UBND PHƯỜNG AN PHÚ").bold = True
            left_cell.add_run("\nPHÒNG ...").bold = True
            right_cell = header_table.rows[0].cells[1].paragraphs[0]
            right_cell.alignment = WD_ALIGN_PARAGRAPH.CENTER
            right_cell.add_run("CỘNG HÒA XÃ HỘI CHỦ NGHĨA VIỆT NAM\n").bold = True
            right_cell.add_run("Độc lập - Tự do - Hạnh phúc").bold = True

            title = doc.add_paragraph()
            title.alignment = WD_ALIGN_PARAGRAPH.CENTER
            title.add_run("\nBIÊN BẢN\nRà soát thông tin thiết bị").bold = True

            doc.add_paragraph(f"Thời gian kiểm tra: {datetime.now().strftime('%H:%M, ngày %d/%m/%Y')}")
            doc.add_paragraph(f"Tên cán bộ công chức sử dụng: {user_info.get('name')} - Đơn vị: {user_info.get('dept')}")

            doc.add_heading('1. Thông tin cấu hình thiết bị', level=2)
            table = doc.add_table(rows=1, cols=2); table.style = 'Table Grid'
            specs = [
                ("Tên máy (Hostname)", hw_data.get("hostname")), ("Địa chỉ IP", hw_data.get("ip_address")), ("Địa chỉ MAC", hw_data.get("mac_address")),
                ("Hệ điều hành", hw_data.get("os_version")), ("Windows Product Key", win_key),
                ("Số Serial", hw_data.get("serial_number")), ("Bộ xử lý (CPU)", hw_data.get("cpu")),
                ("Bộ nhớ RAM", hw_data.get("ram")), ("Thiết bị lưu trữ", hw_data.get("disk")),
                ("Phiên bản Office", off_version), ("Trạng thái bản quyền Office", off_info)
            ]
            for item, val in specs:
                row = table.add_row().cells
                row[0].text = str(item); row[1].text = str(val)

            doc.add_heading('2. Danh sách phần mềm được cài đặt trên thiết bị', level=2)
            software_table = doc.add_table(rows=1, cols=6)
            software_table.style = 'Table Grid'
            s_cells = software_table.rows[0].cells
            s_cells[0].text = 'STT'
            s_cells[1].text = 'Tên phần mềm'
            s_cells[2].text = 'Phiên bản'
            s_cells[3].text = 'Mã CVE'
            s_cells[4].text = 'Rủi ro'
            s_cells[5].text = 'Ghi chú'
            for cell in s_cells:
                cell.paragraphs[0].runs[0].bold = True

            if software_list:
                for i, sw in enumerate(software_list, start=1):
                    row = software_table.add_row().cells
                    row[0].text = str(i)
                    row[1].text = str(sw.get('name', ''))
                    row[2].text = str(sw.get('version', ''))
                    row[3].text = str(sw.get('cve', ''))
                    row[4].text = 'Có' if sw.get('is_danger') else 'Không'
                    row[5].text = str(sw.get('note', ''))
            else:
                row = software_table.add_row().cells
                row[0].text = 'Không thu thập được danh sách phần mềm'

            open_ports = network_data.get('open_ports', [])
            doc.add_heading('3. Kiểm tra cổng đang mở trên hệ thống', level=2)
            port_table = doc.add_table(rows=1, cols=4)
            port_table.style = 'Table Grid'
            p_cells = port_table.rows[0].cells
            p_cells[0].text = 'Cổng'
            p_cells[1].text = 'Dịch vụ'
            p_cells[2].text = 'Cảnh báo'
            p_cells[3].text = 'Ghi chú'
            for cell in p_cells:
                cell.paragraphs[0].runs[0].bold = True

            if open_ports:
                for item in open_ports:
                    row = port_table.add_row().cells
                    row[0].text = str(item.get('port', ''))
                    row[1].text = str(item.get('service', ''))
                    row[2].text = str(item.get('warning', ''))
                    row[3].text = str(item.get('note', ''))
            else:
                row = port_table.add_row().cells
                row[0].text = 'Không phát hiện cổng đang mở'

            suspicious_ports = [item for item in open_ports if item.get('warning') == 'Cảnh báo']
            if suspicious_ports:
                warning_paragraph = doc.add_paragraph()
                warning_paragraph.add_run(f"[!] CẢNH BÁO: Phát hiện {len(suspicious_ports)} cổng mở đáng chú ý: " + ", ".join([str(item.get('port', '')) for item in suspicious_ports])).bold = True
           
            doc.add_paragraph("\n")
            sig_table = doc.add_table(rows=1, cols=2)
            sig_table.rows[0].cells[0].paragraphs[0].add_run("CÁN BỘ ĐƯỢC KIỂM TRA\n(Ký, ghi rõ họ tên)").bold = True
            sig_table.rows[0].cells[1].paragraphs[0].add_run("ĐƠN VỊ KIỂM TRA\n(Ký, đóng dấu)").bold = True

            output_dir = self.get_output_dir()
            doc.save(os.path.join(output_dir, f"Bien_Ban_ATTT_{hw_data.get('hostname')}_{datetime.now().strftime('%Y-%m-%d_%H-%M-%S')}.docx"))
            return True
        except Exception as e:
            print(f"Lỗi xuất văn bản Word: {e}"); return False

    def activate_update_button(self, risks):
        if hasattr(self, 'btn_update_ref'):
            self.btn_update_ref.config(state="normal", bg="#28a745", text=f"CẬP NHẬT BẢN VÁ ({len(risks)})")

    def run_worker(self):
        try:
            sheet_link = "https://docs.google.com/spreadsheets/d/11VW-9XNWtjIoYE2b2VEOZNMQA0wx-LrgEr7gEf1JBAA/edit?gid=218817020#gid=218817020"
            
            # FIXED: Toàn bộ cập nhật GUI từ luồng ngầm phải bọc trong .after(0, ...) để tránh treo ứng dụng
            self.root_window.after(0, lambda: self.progress_label.config(text="Đang cập nhật danh sách lỗ hổng mới nhất..."))
            black_list = load_blacklist_from_sheets(sheet_link)
            
            self.root_window.after(0, lambda: self.progress_label.config(text="Đang kiểm tra phần cứng và trình duyệt...", fg="black"))
            hw_data = SystemHardwareScanner().scan()
            browser_data = BrowserSecurityScanner().scan()
            self.root_window.after(0, lambda: self.progress_bar.config(value=20))

            #self.root_window.after(0, lambda: self.progress_label.config(text="Đang rà soát tài liệu mật hệ thống (C:\\)...", fg="darkgreen"))
            #doc_scanner = DocumentSecurityScanner()
            #secret_documents_found = doc_scanner.scan_drives("C:\\") 
            #self.root_window.after(0, lambda: self.progress_bar.config(value=50))

            self.root_window.after(0, lambda: self.progress_label.config(text="Đang kiểm tra rủi ro ứng dụng phần mềm..."))
            cmd = 'powershell "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*, HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*, HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* | Select-Object DisplayName, DisplayVersion | ConvertTo-Json"'
            raw_output = subprocess.check_output(cmd, shell=True).decode('utf-8', errors='ignore')
            data = json.loads(raw_output)
            portable_data = self.scan_portable_apps()
            software_list = []
            danger_found = []
            all_software = data + portable_data
            
            for i, sw in enumerate(all_software):
                if not sw or not sw.get('DisplayName'): continue
                name = sw['DisplayName']
                version = sw.get('DisplayVersion', '0.0.0')
                is_danger, cve_id, cvss, note = False, "", 0, ""
                for target, info in black_list.items():
                    if target.lower() in name.lower():
                        if is_version_at_risk(version, info['risk_expr']):
                            is_danger = True
                            cve_id = info['cve']
                            note = f"Yêu cầu nâng cấp (Rủi ro {info['risk_expr']})"
                            danger_found.append(name)
                        break
                software_list.append({"name": name, "version": version, "cve": cve_id, "is_danger": is_danger, "note": note})
            
            if danger_found:
                self.root_window.after(0, lambda: self.activate_update_button(danger_found))
            self.root_window.after(0, lambda: self.progress_bar.config(value=80))

            self.root_window.after(0, lambda: self.progress_label.config(text="Đang rà soát cổng đang mở trên hệ thống...", fg="darkred"))
            open_ports = self.scan_open_ports()
            self.root_window.after(0, lambda: self.progress_bar.config(value=85))

            final_payload = {
                "user": {"name": self.ho_ten, "email": self.email, "dept": self.phong_ban},
                "system": hw_data, 
                "browsers": browser_data, 
                "software": software_list,
                "network": {"open_ports": open_ports, "warning_count": sum(1 for item in open_ports if item.get('warning') == 'Cảnh báo')},
                "office": {"product_name": self.get_office_version(), "license_status": self.get_office_license_info()}
            }

            if danger_found:
                self.generate_fix_script(danger_found)
                
            self.export_excel(final_payload)
            self.export_docx(final_payload)
            
            self.root_window.after(0, lambda: self.progress_label.config(text="Đang sao lưu tokens bản quyền hệ thống...", fg="purple"))
            self.backup_activation_tokens(hw_data)
            
            self.root_window.after(0, lambda: self.progress_bar.config(value=95))
            try: requests.post(self.n8n_url, json=final_payload, timeout=10)
            except: pass   
            
            self.root_window.after(0, lambda: self.progress_bar.config(value=100))
            status_msg = f"Xong! Phát hiện {len(danger_found)} ứng dụng lỗi thời và {len(open_ports)} cổng đang mở."
            self.queue.put(("SUCCESS", status_msg))
        except Exception as e:
            self.queue.put(("ERROR", f"Lỗi rà soát hệ thống: {str(e)}"))

    def check_queue(self):
        try:
            msg_type, content = self.queue.get_nowait()
            if msg_type == "SUCCESS":
                messagebox.showinfo("THÀNH CÔNG", content)
                self.btn_ref.config(text="ĐÃ RÀ SOÁT XONG", state="disabled")
            elif msg_type == "ERROR":
                messagebox.showerror("THÔNG BÁO", content)
                self.btn_ref.config(state="normal", text="BẮT ĐẦU RÀ SOÁT")
        except: pass
        self.root_window.after(100, self.check_queue)

    def start(self):
        threading.Thread(target=self.run_worker, daemon=True).start()
        self.check_queue()


# --- GIAO DIỆN CHÍNH THỨC CỦA PHẦN MỀM ---
def main_gui():
    global detected_risks, scanner_instance
    detected_risks = []
    
    root = tk.Tk()
    root.title("UBND PHƯỜNG AN PHÚ - RÀ SOÁT ATTT & THIẾT BỊ CƠ BẢN")
    root.geometry("460x580")

    tk.Label(root, text="RÀ SOÁT ATTT & THIẾT BỊ CƠ BẢN - PHƯỜNG AN PHÚ", font=("Arial", 12, "bold"), fg="red").pack(pady=15)
    
    tk.Label(root, text="Họ tên cán bộ:", font=("Arial", 10)).pack()
    entry_name = tk.Entry(root, width=35); entry_name.pack(pady=5)
    
    tk.Label(root, text="Số điện thoại / Email công vụ:", font=("Arial", 10)).pack()
    entry_mail = tk.Entry(root, width=35); entry_mail.pack(pady=5)
    
    tk.Label(root, text="Phòng ban / Bộ phận nghiệp vụ:", font=("Arial", 10)).pack()
    depts = ["PHÒNG VĂN HÓA - XÃ HỘI","VĂN PHÒNG HĐND&UBND", "PHÒNG KINH TẾ, HẠ TẦNG & ĐÔ THỊ", "TRUNG TÂM PVHCCC", "ỦY BAN MẶT TRẬN TỔ QUỐC", "QUÂN SỰ", "TRUNG TÂM Y TẾ", "VP ĐU", "BAN XDĐ", "UBKT","GIÁO DỤC"]
    combo_dept = ttk.Combobox(root, values=depts, width=32, state="readonly"); combo_dept.pack(pady=5)

    progress_label = tk.Label(root, text="Trạng thái: Sẵn sàng thực thi", font=("Arial", 9))
    progress_label.pack(pady=(20, 0))
    
    progress_bar = ttk.Progressbar(root, orient="horizontal", length=320, mode="determinate")
    progress_bar.pack(pady=10)

    def start_scan():
        name, email, dept = entry_name.get().strip(), entry_mail.get().strip(), combo_dept.get()
        if not name or not email or not dept:
            messagebox.showwarning("YÊU CẦU", "Vui lòng nhập đầy đủ thông tin cán bộ trước khi rà soát.")
            return
            
        btn_start.config(state="disabled", text="ĐANG THỰC THI KIỂM TRA...")
        scanner_instance = SecurityScanner(name, email, dept, root, btn_start, progress_bar, progress_label)
        scanner_instance.start()

    btn_start = tk.Button(root, text="BẮT ĐẦU RÀ SOÁT KIỂM TRA", command=start_scan, 
                          bg="#0078d4", fg="white", font=("Arial", 10, "bold"), width=30, height=2)
    btn_start.pack(pady=10)

    def handle_delete_all_passwords():
        confirm = messagebox.askokcancel("XÁC NHẬN CHẶN RÒ RỈ", "Hệ thống sẽ thực hiện dọn dẹp cơ sở dữ liệu mật khẩu trên CHROME, EDGE, CỐC CỐC và FIREFOX.\n\nLƯU Ý: Vui lòng ĐÓNG tất cả trình duyệt trước khi tiếp tục.")
        if confirm:
            try:
                BrowserSecurityScanner().delete_all_browser_passwords()
                messagebox.showinfo("Thành công", "Đã dọn dẹp sạch sẽ mật khẩu lưu trái phép trên các trình duyệt!")
            except Exception as e:
                messagebox.showerror("Lỗi thực thi", f"Không thể xóa tệp tin: {e}")

    btn_clear_all = tk.Button(root, text="XÓA MẬT KHẨU TẤT CẢ TRÌNH DUYỆT", command=handle_delete_all_passwords,
                              bg="#c62828", fg="white", font=("Arial", 10, "bold"), width=30)
    btn_clear_all.pack(pady=10)
    
    root.mainloop()

if __name__ == "__main__":
    main_gui()
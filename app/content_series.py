"""Educational cybersecurity content series: Tools/OSINT, Case Studies, Network, MITRE, Quizzes."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any

from app.llm_client import chat_completion
from app.storage import is_already_posted

TOOLS_CATALOG: list[dict[str, str]] = [
    {
        "id": "tool:nmap",
        "name": "Nmap (Network Mapper)",
        "category": "امنیت شبکه و کشف سرویس‌ها",
        "summary": "استاندارد طلایی پویش پورت‌ها، تشخیص نسخه سرویس‌ها، سیستم‌عامل و اجرای اسکریپت‌های NSE برای کشف باگ‌های شبکه.",
        "command": "nmap -sV -sC -T4 target.example.com",
        "defense": "پورت‌های غیرضروری را با فایروال ببندید و رفتار پویش پورت را در IDS/Suricata مانیتور کنید.",
        "image_prompt": "Dark futuristic network radar scanning glowing server nodes, Nmap cybersecurity concept art, neon cyan, no text",
    },
    {
        "id": "tool:sherlock",
        "name": "Sherlock (OSINT)",
        "category": "OSINT و ردپای دیجیتال",
        "summary": "جستجوی خودکار یک نام کاربری در صدها شبکه اجتماعی و پلتفرم آنلاین برای کشف ردپای دیجیتال و تهدیدات هویتی.",
        "command": "sherlock target_username --timeout 10",
        "defense": "از نام کاربری یکسان در سرویس‌های حساس و شخصی استفاده نکنید و حریم خصوصی پروفایل‌ها را محدود کنید.",
        "image_prompt": "Digital detective magnifying glass inspecting glowing social graph nodes on dark cyber background, OSINT concept art, no text",
    },
    {
        "id": "tool:nuclei",
        "name": "Nuclei (ProjectDiscovery)",
        "category": "اسکن آسیب‌پذیری و CVE",
        "summary": "اسکنر فوق‌سریع مبتنی بر قالب‌های YAML برای شناسایی فوری آسیب‌پذیری‌های CVE جدید و تنظیمات غلط روی وب و API.",
        "command": "nuclei -u https://target.example.com -severity critical,high",
        "defense": "اسکن منظم سرویس‌های اینترنتی با Nuclei قبل از مهاجمان و بستن فوری پچ‌ها.",
        "image_prompt": "High-tech laser scanner inspecting glowing web API shields in dark cyber room, vulnerability assessment art, no text",
    },
    {
        "id": "tool:wireshark",
        "name": "Wireshark",
        "category": "تحلیل ترافیک و جرم‌شناسی شبکه",
        "summary": "تحلیل‌گر عمیق بسته‌های شبکه (DPI) برای بررسی ترافیک زنده، کشف بدافزارهای پنهان و عیب‌یابی پروتکل‌ها.",
        "command": "tshark -i eth0 -f 'tcp port 443' -Y 'tls.handshake.type == 1'",
        "defense": "استفاده از رمزنگاری سرتاسری TLS 1.3 و مانیتورینگ خروج غیرعادی ترافیک (Egress Filtering).",
        "image_prompt": "Glowing digital data packets flowing through fiber optic glass conduits in dark cyber lab, Wireshark concept art, no text",
    },
    {
        "id": "tool:amass",
        "name": "OWASP Amass",
        "category": "OSINT و کشف سطح حمله (Attack Surface)",
        "summary": "کشف عمیق زیردامنه‌ها، سوابق DNS و دارایی‌های فراموش‌شده سازمان از طریق ده‌ها منبع اطلاعاتی و لاگ گواهی‌ها.",
        "command": "amass enum -passive -d example.com",
        "defense": "پایش مداوم ساب‌دامین‌های رهاشده برای جلوگیری از Subdomain Takeover.",
        "image_prompt": "Dark cybernetic world map showing glowing subdomain network branches and DNS nodes, OWASP Amass art, no text",
    },
    {
        "id": "tool:maltego",
        "name": "Maltego",
        "category": "OSINT و تحلیل گراف ارتباطات",
        "summary": "ترسیم گراف ارتباطی بین دامنه‌ها، IPها، ایمیل‌ها و پروفایل‌ها برای کشف زیرساخت گروه‌های مهاجم.",
        "command": "Maltego CE -> Domain / IP / Person Transforms",
        "defense": "فعال‌سازی WHOIS Privacy و تفکیک زیرساخت دامنه‌های داخلی از سرویس‌های عمومی.",
        "image_prompt": "Interactive 3D glowing threat intelligence graph connecting nodes in dark room, cybersecurity analysis art, no text",
    },
]

CASE_STUDIES: list[dict[str, str]] = [
    {
        "id": "case:stuxnet_2010",
        "title": "استاکس‌نت (Stuxnet) — ۲۰۱۰",
        "target": "تأسیسات غنی‌سازی نطنز",
        "actor": "عملیات پیشرفته دولتی (APT)",
        "how": "نفوذ به شبکه ایزوله (Air-Gapped) از طریق فلش مموری آلوده پیمانکاران + استفاده هم‌زمان از چند Zero-Day ویندوز و هدف‌گیری کنترلرهای صنعتی زیمنس (PLC).",
        "defense": "قفل کامل پورت‌های USB، کنترل سخت‌گیرانه تجهیزات پیمانکاران و جداسازی کامل شبکه صنعتی (OT) از شبکه اداری (IT).",
        "image_prompt": "Dark industrial control room with glowing turbine and cybernetic circuit warning lights, dramatic tech editorial art, no text",
    },
    {
        "id": "case:target_2013",
        "title": "هک فروشگاه‌های زنجیره‌ای Target — ۲۰۱۳",
        "target": "شرکت Target (سرقت اطلاعات ۴۰ میلیون کارت بانکی)",
        "actor": "گروه‌های جرائم مالی سایبری",
        "how": "مهاجمان به جای حمله مستقیم، سیستم پیمانکار تهویه مطبوع (HVAC) را هک کردند و با دسترسی شبکه‌ای آن به شبکه مرکزی و صندوق‌های فروش (POS) نفوذ کردند.",
        "defense": "اعمال اصل حداقل دسترسی (Least Privilege) برای پیمانکاران، ایزوله‌سازی شبکه POS و پایش حرکت جانبی (Lateral Movement) با SIEM.",
        "image_prompt": "Dark digital retail network with glowing firewall barrier blocking lateral movement, cybersecurity editorial art, no text",
    },
    {
        "id": "case:sony_2014",
        "title": "هک سونی پیکچرز (Sony Pictures) — ۲۰۱۴",
        "target": "استودیوی فیلم‌سازی Sony Pictures",
        "actor": "گروه تهدید پیشرفته (APT / Wiper)",
        "how": "سرقت رمزهای مدیران سیستم با ایمیل‌های فیشینگ هدفمند (Spear-Phishing)، استخراج ترابایت‌ها داده محرمانه و تخریب سرورها با بدافزار Wiper.",
        "defense": "اجباری کردن احراز هویت دومرحله‌ای مقاوم در برابر فیشینگ (MFA)، بکاپ‌های آفلاین تغییرناپذیر و سامانه‌های جلوگیری از نشت داده (DLP).",
        "image_prompt": "Dark cinema data vault surrounded by glowing cyber shield and broken phishing hook, sleek cybersecurity art, no text",
    },
    {
        "id": "case:equifax_2017",
        "title": "نشت عظیم Equifax — ۲۰۱۷",
        "target": "مؤسسه اعتباری Equifax (داده ۱۴۷ میلیون نفر)",
        "actor": "مهاجمان بهره‌بردار از آسیب‌پذیری وب",
        "how": "بهره‌برداری از آسیب‌پذیری معروف Apache Struts (CVE-2017-5638) که پچ آن ماه‌ها قبل منتشر شده بود اما روی پورتال عمومی نصب نشده بود.",
        "defense": "چرخه خودکار مدیریت آسیب‌پذیری و نصب سریع پچ‌ها (Patch Management) برای سرویس‌های اینترنتی + داشتن فهرست دقیق نرم‌افزارها (SBOM).",
        "image_prompt": "Glowing cyber fortress wall with a cracked glass brick being sealed by automated patch shield, dark tech art, no text",
    },
    {
        "id": "case:solarwinds_2020",
        "title": "حمله زنجیره تأمین SolarWinds — ۲۰۲۰",
        "target": "نهادهای دولتی و شرکت‌های Fortune 500",
        "actor": "گروه جاسوسی سایبری (SUNBURST APT)",
        "how": "نفوذ به سیستم بیلد نرم‌افزار SolarWinds و تزریق بک‌دور امضاشده داخل آپدیت رسمی Orion که هزاران سازمان خودکار نصبش کردند.",
        "defense": "امن‌سازی پایپ‌لاین CI/CD، بررسی یکپارچگی بیلد و استفاده از EDR برای تشخیص رفتار غیرعادی نرم‌افزارهای معتبر.",
        "image_prompt": "Glowing software supply chain pipeline with digital security scanner inspecting code blocks, dark futuristic art, no text",
    },
    {
        "id": "case:colonial_2021",
        "title": "باج‌افزار Colonial Pipeline — ۲۰۲۱",
        "target": "بزرگ‌ترین خط لوله سوخت شرق آمریکا",
        "actor": "گروه باج‌افزاری DarkSide",
        "how": "ورود از طریق یک اکانت قدیمی VPN که رمز آن در نشت قبلی لو رفته بود و فاقد احراز هویت دومرحله‌ای (MFA) بود.",
        "defense": "فعال‌سازی اجباری MFA روی تمام VPNها و دسترسی‌های ریموت + حذف اکانت‌های قدیمی و جداسازی شبکه IT از OT.",
        "image_prompt": "Dark futuristic energy pipeline protected by glowing biometric MFA digital lock, cybersecurity editorial illustration, no text",
    },
]

NETWORK_TIPS: list[dict[str, str]] = [
    {
        "id": "net:ssh_hardening",
        "title": "سخت‌سازی فوری سرور لینوکس (SSH Hardening)",
        "body": "ورود با پسورد و یوزر root را در /etc/ssh/sshd_config ببندید (PasswordAuthentication no و PermitRootLogin no)، فقط کلید SSH Ed25519 مجاز باشد و Fail2Ban را فعال کنید.",
        "image_prompt": "Glowing encrypted SSH terminal tunnel with steel cyber lock on dark background, minimal tech art, no text",
    },
    {
        "id": "net:segmentation",
        "title": "تقسیم‌بندی شبکه (VLAN & Micro-segmentation)",
        "body": "سرورهای دیتابیس، شبکه کاربران و دوربین‌ها/IoT را در VLANهای جدا قرار دهید تا اگر یک سیستم آلوده شد، مهاجم نتواند به کل شبکه حرکت جانبی (Lateral Movement) کند.",
        "image_prompt": "Segmented dark cyber grid divided by glowing neon blue firewall walls, network architecture art, no text",
    },
    {
        "id": "net:egress_filtering",
        "title": "فیلتر ترافیک خروجی (Egress Filtering)",
        "body": "بیشتر ادمین‌ها فقط ترافیک ورودی را می‌بندند! با بستن اتصال‌های خروجی غیرضروری سرورها به اینترنت، حتی اگر بدافزار اجرا شود نمی‌تواند به سرور فرماندهی (C2) وصل شود.",
        "image_prompt": "Digital firewall shield inspecting outgoing glowing data beams from server rack, dark cyber art, no text",
    },
    {
        "id": "net:mfa_vpn",
        "title": "امن‌سازی دسترسی‌های VPN و ریموت",
        "body": "بیش از ۸۰٪ نفوذهای باج‌افزاری از VPN یا RDP بدون MFA شروع می‌شوند. از MFA مقاوم در برابر فیشینگ (TOTP/FIDO2) استفاده کنید و دسترسی ادمین‌ها را به IP ثابت محدود کنید.",
        "image_prompt": "Glowing two-factor authentication hardware key unlocking a secure VPN tunnel, dark tech illustration, no text",
    },
]

MITRE_TECHNIQUES: list[dict[str, str]] = [
    {
        "id": "mitre:t1566",
        "code": "T1566 — Phishing",
        "title": "فیشینگ هدفمند (Initial Access)",
        "how": "ارسال ایمیل یا فایل جعلی (مثلاً فاکتور PDF/HTML یا لینک لاگین تقلبی) برای سرقت رمز عبور یا اجرای بدافزار اولیه.",
        "detect": "بررسی هدرهای SPF/DKIM/DMARC، مسدودسازی فایل‌های اجرایی/اسکریپتی در ایمیل و آموزش شبیه‌سازی فیشینگ.",
        "image_prompt": "Cybernetic digital shield deflecting a glowing neon phishing hook above an inbox, dark tech art, no text",
    },
    {
        "id": "mitre:t1071",
        "code": "T1071 — Application Layer Protocol (DNS Tunneling)",
        "title": "تونل‌زنی مخفی روی DNS",
        "how": "بدافزار داده‌های سرقت‌شده را داخل درخواست‌های طولانی زیردامنه DNS پنهان می‌کند تا از فایروال معمولی عبور کند.",
        "detect": "پایش طول غیرطبیعی دامنه‌ها، تعداد بالای درخواست‌های TXT/NULL و مسدودکردن DNS مستقیم به جز سرور مجاز سازمان.",
        "image_prompt": "Hidden glowing data stream inside DNS packet wave being caught by cyber radar, dark editorial art, no text",
    },
    {
        "id": "mitre:t1550",
        "code": "T1550.002 — Pass-the-Hash",
        "title": "عبور با هش (بدون نیاز به رمز اصلی)",
        "how": "مهاجم پس از سرقت هش NTLM از حافظه سیستم (LSASS)، بدون کرک کردن رمز عبور، با همان هش به سرورهای دیگر ویندوز لاگین می‌کند.",
        "detect": "فعال‌سازی Credential Guard در ویندوز، محدودکردن دسترسی ادمین‌های محلی (LAPS) و رصد Event ID 4624 نوع ۳.",
        "image_prompt": "Glowing cryptographic hash key intercepted by Windows Defender cyber shield, dark futuristic art, no text",
    },
    {
        "id": "mitre:t1190",
        "code": "T1190 — Exploit Public-Facing Application",
        "title": "بهره‌برداری از سرویس‌های اینترنتی",
        "how": "حمله مستقیم به باگ‌های SQLi، RCE یا آپلود فایل روی وب‌سایت‌ها، APIها و فایروال‌های متصل به اینترنت.",
        "detect": "استفاده از WAF، اسکن مداوم با Nuclei، به‌روزرسانی سریع پچ‌ها و اجرای سرویس‌ها با دسترسی محدود.",
        "image_prompt": "Glowing web application firewall dome blocking red exploit vectors in dark cyberspace, modern tech art, no text",
    },
]

SECURITY_QUIZZES: list[dict[str, Any]] = [
    {
        "id": "quiz:01",
        "question": "کدام اقدام بیشترین تأثیر فوری را در جلوگیری از نفوذ باج‌افزار از طریق VPN دارد؟",
        "options": [
            "تغییر پورت پیش‌فرض SSH",
            "فعال‌سازی احراز هویت دومرحله‌ای (MFA)",
            "خاموش کردن فایروال محلی",
            "نصب آنتی‌ویروس رایگان بدون آپدیت",
        ],
        "correct_id": 1,
        "explanation": "بخش بزرگی از حملات باج‌افزاری (مثل Colonial Pipeline) با رمزهای لو‌رفته و VPN بدون MFA انجام می‌شوند.",
    },
    {
        "id": "quiz:02",
        "question": "وقتی یک آسیب‌پذیری وارد لیست CISA KEV می‌شود، یعنی چه؟",
        "options": [
            "فقط یک باگ تئوری و بی‌خطر است",
            "هنوز هیچ پچی برای آن وجود ندارد",
            "هکرها همین الان در دنیای واقعی از آن سوءاستفاده می‌کنند",
            "فقط مربوط به گوشی‌های قدیمی است",
        ],
        "correct_id": 2,
        "explanation": "CISA KEV فهرست آسیب‌پذیری‌هایی است که شواهد سوءاستفاده فعال (Active Exploitation) برای آن‌ها ثبت شده است.",
    },
    {
        "id": "quiz:03",
        "question": "اصلی‌ترین دلیل خطرناک بودن حمله SolarWinds (۲۰۲۰) چه بود؟",
        "options": [
            "قطعی اینترنت جهانی",
            "آلوده‌شدن آپدیت رسمی نرم‌افزار در زنجیره تأمین",
            "حذف دستی فایل‌ها توسط کاربران",
            "استفاده از رمز وای‌فای ضعیف",
        ],
        "correct_id": 1,
        "explanation": "مهاجمان کد مخرب را داخل آپدیت رسمی و امضاشده محصول Orion تزریق کردند تا مشتریان خودکار نصب کنند.",
    },
    {
        "id": "quiz:04",
        "question": "ابزار Sherlock در حوزه OSINT دقیقاً چه کاری انجام می‌دهد؟",
        "options": [
            "پویش پورت‌های باز سرور",
            "تحلیل بسته‌های شبکه",
            "جستجوی نام کاربری در صدها شبکه اجتماعی",
            "کرک کردن فایل‌های زیپ",
        ],
        "correct_id": 2,
        "explanation": "Sherlock نام کاربری هدف را در صدها پلتفرم عمومی بررسی می‌کند تا ردپای دیجیتال را پیدا کند.",
    },
]


def _pick_next_item(items: list[dict[str, Any]], db_path: Path | None = None) -> dict[str, Any]:
    for item in items:
        if not is_already_posted(item["id"], db_path=db_path):
            return item
    return items[0]


async def build_tool_post(db_path: Path | None = None) -> tuple[str, str, str, str]:
    """Return (item_id, html_caption, image_prompt, title) for Tool of the Day."""
    item = _pick_next_item(TOOLS_CATALOG, db_path=db_path)
    extra = await chat_completion(
        system_prompt="In 2 crisp Persian sentences, add one practical real-world use-case tip for this security tool (plain text).",
        user_prompt=f"Tool: {item['name']}\nSummary: {item['summary']}",
    )
    tip_line = f"\n\n✨ <b>کاربرد عملی:</b> {html.escape(extra[:260])}" if extra else ""
    caption = (
        f"🧰 <b>ابزار روز: {html.escape(item['name'])}</b>\n"
        f"🏷 <i>{html.escape(item['category'])}</i>\n\n"
        f"📌 <b>کاربرد:</b>\n{html.escape(item['summary'])}\n\n"
        f"⌨️ <b>مثال دستور:</b>\n<code>{html.escape(item['command'])}</code>\n\n"
        f"🛡 <b>نکته دفاعی:</b>\n{html.escape(item['defense'])}"
        f"{tip_line}"
    )
    return item["id"], caption[:1020], item["image_prompt"], item["name"]


async def build_case_study_post(db_path: Path | None = None) -> tuple[str, str, str, str]:
    """Return (item_id, html_caption, image_prompt, title) for Historical Hack Case Study."""
    item = _pick_next_item(CASE_STUDIES, db_path=db_path)
    caption = (
        f"📜 <b>پرونده هک تاریخی: {html.escape(item['title'])}</b>\n\n"
        f"🎯 <b>هدف:</b> {html.escape(item['target'])}\n"
        f"🕵️ <b>مهاجم:</b> {html.escape(item['actor'])}\n\n"
        f"🔓 <b>چطور هک شد؟</b>\n{html.escape(item['how'])}\n\n"
        f"🛡 <b>مقابله و درس امنیتی:</b>\n{html.escape(item['defense'])}"
    )
    return item["id"], caption[:1020], item["image_prompt"], item["title"]


async def build_network_tip_post(db_path: Path | None = None) -> tuple[str, str, str, str]:
    """Return (item_id, html_caption, image_prompt, title) for Network Hardening Tip."""
    item = _pick_next_item(NETWORK_TIPS, db_path=db_path)
    caption = (
        f"🌐 <b>امنیت شبکه: {html.escape(item['title'])}</b>\n\n"
        f"{html.escape(item['body'])}"
    )
    return item["id"], caption[:1020], item["image_prompt"], item["title"]


async def build_mitre_post(db_path: Path | None = None) -> tuple[str, str, str, str]:
    """Return (item_id, html_caption, image_prompt, title) for MITRE ATT&CK Breakdown."""
    item = _pick_next_item(MITRE_TECHNIQUES, db_path=db_path)
    caption = (
        f"⚔️ <b>تکنیک حمله (MITRE ATT&amp;CK): {html.escape(item['code'])}</b>\n"
        f"📌 <b>{html.escape(item['title'])}</b>\n\n"
        f"🔍 <b>نحوه اجرا:</b>\n{html.escape(item['how'])}\n\n"
        f"🛡 <b>تشخیص و مقابله:</b>\n{html.escape(item['detect'])}"
    )
    return item["id"], caption[:1020], item["image_prompt"], item["title"]


def pick_quiz(db_path: Path | None = None) -> dict[str, Any]:
    """Pick the next unposted cybersecurity quiz."""
    return _pick_next_item(SECURITY_QUIZZES, db_path=db_path)

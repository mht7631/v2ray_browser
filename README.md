# V2Ray Browser Switcher 2.1 — معماری مستقل از Python

این نسخه از Chrome Native Messaging + میزبان Go + Xray Core استفاده می‌کند. هیچ HTTP bridge محلی، Python، pip یا فایل BAT برای اجرای روزمره لازم نیست.

## اجزای بسته
- `chrome_extension/`: افزونه Manifest V3
- `native_host/main.go`: کد کامل Native Messaging Host
- `native_host/v2ray-native-host.exe`: فایل اجرایی Windows amd64 (پس از Build)
- `installer/install.ps1`: ثبت Native Messaging Host در رجیستری کاربر جاری Chrome
- `installer/uninstall.ps1`: حذف ثبت Native Host و توقف Xray

## نصب Windows 11 x64
1. فایل رسمی Xray Core را فقط از https://github.com/XTLS/Xray-core/releases دریافت کنید.
2. از ZIP رسمی، `xray.exe` و فایل‌های داده‌ای `geoip.dat` و `geosite.dat` و در صورت وجود `wintun.dll` را در پوشه `native_host` کپی کنید. `xray.exe` باید دقیقاً کنار `v2ray-native-host.exe` باشد.
3. اگر `v2ray-native-host.exe` در بسته موجود نیست، Go را نصب و از PowerShell در ریشه پروژه اجرا کنید: `powershell -ExecutionPolicy Bypass -File .\build_windows.ps1`.
4. PowerShell را در ریشه پروژه باز کنید و اجرا کنید: `powershell -ExecutionPolicy Bypass -File .\installer\install.ps1`.
5. Chrome را کاملاً ببندید و دوباره اجرا کنید.
6. در `chrome://extensions` حالت Developer mode را روشن و `chrome_extension` را با Load unpacked بارگذاری کنید.
7. لینک VLESS / VMess / Trojan / Shadowsocks را اضافه و Connect کنید.
8. دکمه «پینگ» تست واقعی HTTPS را با اجرای موقت Xray و عبور از SOCKS5 برای هر پروفایل انجام می‌دهد؛ این تست به سرور مقصد عمومی `www.gstatic.com:443` نیاز دارد.

## تست
- ابتدا `xray.exe version` را در پوشه `native_host` بررسی کنید.
- پس از اتصال افزونه، اجرا کنید: `curl.exe --socks5-hostname 127.0.0.1:10809 https://api.ipify.org`
- برای مقایسه IP مستقیم: `curl.exe https://api.ipify.org`
- گزارش Xray: `%LOCALAPPDATA%\V2RayBrowser\xray.log`
- فایل کانفیگ موقت: `%LOCALAPPDATA%\V2RayBrowser\running.json` (حاوی اطلاعات حساس است؛ با دیگران به اشتراک نگذارید.)

## حذف
`powershell -ExecutionPolicy Bypass -File .\installer\uninstall.ps1` را اجرا کنید و افزونه را از Chrome حذف کنید.

## پینگ و عیب‌یابی
- پینگ، صرفاً TCP connect نیست: یک نمونه موقت Xray با پورت SOCKS تصادفی اجرا می‌شود و HTTPS از داخل تونل تا `www.gstatic.com:443` آزمایش می‌شود.
- پینگ ناموفق می‌تواند ناشی از خاموش بودن سرور، لینک ناقص، محدودیت شبکه یا در دسترس نبودن مقصد تست باشد.
- Xray جدید، VLESS عمومی بدون TLS/REALITY یا VLESS Encryption را رد می‌کند. برنامه عمداً TLS را خودکار اضافه نمی‌کند؛ چون ممکن است با تنظیمات سرور ناسازگار و ناامن باشد. لینک صحیح را از ارائه‌دهنده دریافت کنید.

## نکات امنیتی و محدودیت‌ها
- Native Messaging فقط به Extension ID ثابت این بسته اجازه اتصال می‌دهد؛ بسته را از همین منبع و با همین `manifest.json` بارگذاری کنید. حذف/تغییر کلید `key` شناسه افزونه را عوض می‌کند و اتصال Native Host را می‌شکند.
- میزبان فقط `xray.exe` هم‌پوشه خود را اجرا می‌کند و مسیر اجرایی دلخواه از UI نمی‌پذیرد.
- `allowInsecure` در TLS به‌صورت پیش‌فرض خاموش است.
- Shadowsocks با پارامتر `plugin` فعلاً رد می‌شود؛ پشتیبانی از پلاگین‌های جانبی نیازمند توزیع و مدیریت امن باینری‌های جداگانه است.
- Xray و میزبان Go باید هر دو Windows amd64 باشند.
- `geoip.dat` و `geosite.dat` برای کانفیگ‌هایی که از دامنه‌های `geoip:` / `geosite:` استفاده می‌کنند لازم‌اند.
- Chrome پراکسی مرورگر را مدیریت می‌کند؛ این پروژه VPN سراسری ویندوز نیست و ترافیک برنامه‌های دیگر را تونل نمی‌کند.
- تست‌های این بسته صحت پروتکل/سرور واقعی، DNS leak، WebRTC و IPv6 را اثبات نمی‌کنند؛ این موارد باید جداگانه آزمایش شوند.

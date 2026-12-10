# Write-up: Crypto Failures (TryHackMe)

> یادداشت شخصی از مسیر خودم روی این باکس. ترتیب کار همون ترتیبیه که واقعاً رفتم: ریکان → افشای سورس → تحلیل طرح رمز → جعل کوکی → فلگ → بازیابی کلید بایت‌به‌بایت. هیچ write-up یا حل آنلاینی نگاه نکردم؛ همه‌چیز از خود تارگت درآمد.

---

## ۰) اطلاعات اولیه

- هدف: ماشین لینوکس با وب‌سرور Apache + PHP 8.3
- ابزار: AttackBox (بدون VPN، از داخل شبکه‌ی آزمایشی)
- محدودیت: زمان. پس هیچ مرحله‌ی اضافه‌ای نمی‌رم — هر قدم باید داده‌ی جدید بده.

## ۱) ریکان

اول سطح سرویس رو با nmap زدم تا بدونم با چی طرفم:

```bash
nmap -sV -sC 10.112.169.54
```

نتیجه: SSH روی ۲۲ و HTTP روی ۸۰ (Apache 2.4.59 / PHP 8.3.8). بقیه بسته.

نکته‌ی مهم توی هدرها بود: صفحه‌ی روت `302` می‌داد و همون‌جا دو تا کوکی ست می‌کرد:

```
Set-Cookie: secure_cookie=Q0Rny./Q7NzboQ0ow9NW...
Set-Cookie: user=guest
```

چون اسم روم «Crypto Failures» بود، تمرکزم رو گذاشتم روی `secure_cookie`.

## ۲) افشای سورس

اول با gobuster دنبال مسیرها و فایل‌های بکاپ رفتم:

```bash
gobuster dir -u http://10.112.169.54 -w /usr/share/wordlists/dirb/common.txt -x php,txt,js,html,bak -t 50
```

`index.php.bak` با کد ۲۰۰ و ۱۹۷۹ بایت برگشت — یعنی سورس کامل. خود کد هم توی کامنتش نوشته بود «یادت نره فایل‌های `.bak` رو پاک کنی». گرفتمش:

```bash
curl -s http://10.112.169.54/index.php.bak
```

## ۳) تحلیل طرح رمز

تابع‌های مهم سورس:

```php
$secure_cookie_string = $user.":".$_SERVER['HTTP_USER_AGENT'].":".$ENC_SECRET_KEY;
$secure_cookie = make_secure_cookie($secure_cookie_string, $SALT);
```

و بعد:

```php
function make_secure_cookie($text,$SALT) {
    foreach ( str_split($text,8) as $el ) {
        $secure_cookie .= cryptstring($el,$SALT);
    }
}
function cryptstring($what,$SALT){ return crypt($what,$SALT); }
```

سه ضعف جدی اینجا هست:

1. **`crypt()` با سالت ۲ کاراکتری = DES.** خروجی هر بلاک ۱۳ کاراکتره و سالت همون ۲ کاراکتر اول کوکیه. (این توضیح می‌داد چرا کوکی `.` و `/` داشت — الفبای DES crypt، نه base64.)
2. **هر بلاک ۸ بایتی جدا و مستقل هش می‌شه، بدون زنجیره‌سازی.** یعنی بلاک‌ها به هم قفل نیستن.
3. **`user` اول رشته می‌آد و `guest` و `admin` هم‌طولن (هر دو ۶ کاراکتر با کولون).** پس با ثابت نگه‌داشتن UA، فقط بلاک اول فرق می‌کنه و بقیه بلاک‌ها — از جمله بخش کلید — دقیقاً سر جاشون می‌مونن.

سالت هم چون همون ۲ کاراکتر اول کوکیه، از خود کوکی خونده می‌شه. پس برای جعل، هیچ نیازی به کلید نداریم.

## ۴) جعل کوکی و گرفتن فلگ وب

UA رو عمداً یک‌کاراکتری (`X`) گذاشتم تا ساختار بلاک‌ها قابل پیش‌بینی و بعداً کلید هم روی مرز بلاک بیفته. کوکی مهمان رو گرفتم، سالت رو برداشتم، و بلاک اول (`guest:X:`) رو با معادل `admin:X:` عوض کردم:

```bash
T=10.112.169.54; UA="X"
curl -s -A "$UA" -c /tmp/cj http://$T/ -o /dev/null
COOKIE=$(awk '/secure_cookie/{print $7}' /tmp/cj)
SALT=${COOKIE:0:2}
BLOCK=$(python3 -c "import crypt;print(crypt.crypt('admin:X:','$SALT'))")
FORGED="$BLOCK${COOKIE:13}"
curl -s -A "$UA" -H "Cookie: user=admin; secure_cookie=$FORGED" http://$T/
```

سرور کوکی رو معتبر دونست و فلگ چاپ شد:

```
congrats: THM{ok_you_f0und_w3b_fl4g_6cbe2bc}. Now I want the key
```

**فلگ وب:** `THM{ok_you_f0und_w3b_fl4g_6cbe2bc}`

## ۵) بازیابی کلید

این بار هدف خود `ENC_SECRET_KEY` بود. اول سعی کردم با هش‌های استخراج‌شده و rockyou بزنم، اما دو مشکل: مقادیر کوکی توی جار `%2F`-encoded بودن (طول/تراز به‌هم می‌خورد) و مهم‌تر، کلید ۱۵۴ کاراکتره — کرک کورکورانه‌ی بلاک‌های ۸ بایتی وسط یک جمله با rockyou عملاً بی‌فایده‌ست.

پس همون ضعف «بلاک مستقل» رو برعکس استفاده کردم: **حمله‌ی بایت‌به‌بایت با جابه‌جایی مرز بلاک.**

منطق: طول UA رو طوری انتخاب می‌کنم که بایت مجهول کلید همیشه **آخرین بایت** یک بلاک باشه؛ ۷ بایت قبلی‌اش یا از پیشوند (`guest:` و خود UA) معلومن یا از بایت‌های قبلاً بازیابی‌شده. بعد فقط ۹۵ کاراکتر چاپ‌پذیر رو لوکال روی همون بلاک امتحان می‌کنم و با هش سرور مقایسه می‌کنم. با هر بایت یک پله جلو می‌رم.

فرمول طول UA برای ایندکس `i`:

$$L = (-i) \bmod 8 \quad (\text{اگر صفر شد، } 8)$$

اسکریپت:

```python
import http.client, urllib.parse, sys, time
import crypt

T = "10.112.169.54"

def get_cookie(L):
    for _ in range(5):
        try:
            c = http.client.HTTPConnection(T, timeout=15)
            c.request("GET", "/", headers={"User-Agent": "A"*L})
            r = c.getresponse()
            val = None
            for k, v in r.getheaders():
                if k.lower() == "set-cookie" and v.startswith("secure_cookie="):
                    val = urllib.parse.unquote(v.split(";")[0].split("=", 1)[1])
            r.read(); c.close()
            if val: return val
        except Exception:
            time.sleep(0.3)
    return None

key = b""
for i in range(300):
    L = ((-i) % 8) or 8
    ck = get_cookie(L)
    if not ck:
        print("no cookie at", i); break
    salt = ck[:2]
    bidx = (7 + L + i) // 8
    blk = ck[bidx*13:(bidx+1)*13]
    if len(blk) < 13:
        print("end of key"); break
    start = bidx * 8
    target = 7 + L + i
    prefix = b"guest:" + b"A"*L + b":"
    plain = bytearray()
    for off in range(start, start + 8):
        if off == target:
            plain.append(0)
        elif off < len(prefix):
            plain.append(prefix[off])
        else:
            ki = off - len(prefix)
            plain.append(key[ki] if ki < len(key) else 0)
    found = None
    for b in range(32, 127):
        plain[7] = b
        if crypt.crypt(bytes(plain).decode("latin-1"), salt) == blk:
            found = b; break
    if found is None:
        print("stop at", i); break
    key += bytes([found])
    print(i, chr(found), "|", key.decode("latin-1"), flush=True)

print("\nKEY:", key.decode("latin-1"))
```

خروجی، بایت‌به‌بایت، کلید رو باز کرد — و خود کلید هم یک فلگ بود که با `}` تمیز بسته شد (بعد از ۱۵۴ بایت، حدس‌ها متوقف شدن چون بلاک بعدی وجود نداشت):

```
THM{Traditional_Own_Crypto_is_Always_Surprising!_and_this_hopefully_is_not_easy_to_crack_e41d20b5b0989cac65ed4a090cace944bf30e6d3ab88f9d447f52fd2140525b9}
```

**کلید رمزنگاری:** همون رشته‌ی بالا.

## ۶) درس‌ها

- `crypt()` با سالت ۲ کاراکتری، DES با ۸ بایت مؤثر است — نه «رمزنگاری نظامی».
- هش کردن بلاک‌های ۸ بایتی بدون زنجیره (بدون IV و بدون حالت CBC/ECB واقعی) یعنی هر بلاک مستقله: هم قابل جعل، هم قابل بازیابی بایت‌به‌بایت.
- گذاشتن فیلد قابل‌کنترل (`user`) قبل از داده‌ی حساس و **هم‌طول بودن** مقدارها، کلید حمله‌ی جابه‌جایی مرز رو باز کرد.
- فایل بکاپ لو رفته (`index.php.bak`) روی سرور زنده، نصف کار رو انجام داده بود.

## ۷) جمع‌بندی

| مرحله | خروجی |
|---|---|
| ریکان | پورت ۸۰، کوکی `secure_cookie` مشکوک |
| افشای سورس | `index.php.bak` |
| تحلیل | DES روی بلاک‌های مستقل، بدون زنجیره، با `user` هم‌طول |
| جعل | تعویض بلاک اول به `admin` → فلگ وب |
| بازیابی کلید | حمله‌ی بایت‌به‌بایت با جابه‌جایی مرز بلاک |

جواب‌ها:
- Web flag: `THM{ok_you_f0und_w3b_fl4g_6cbe2bc}`
- Key: `THM{Traditional_Own_Crypto_is_Always_Surprising!_and_this_hopefully_is_not_easy_to_crack_e41d20b5b0989cac65ed4a090cace944bf30e6d3ab88f9d447f52fd2140525b9}`

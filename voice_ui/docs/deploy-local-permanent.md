# 🚀 Deploy Permanen di Local (macOS)

Panduan ini menjelaskan cara menjalankan **AI Voice Chat** secara permanen di localhost Macbook, sehingga service tetap berjalan walaupun laptop di-restart atau dimatikan lalu dinyalakan kembali.

---

## 📋 Prasyarat

- macOS (dikonfirmasi pada macOS Tahoe 26.5)
- Node.js terinstall di `/usr/local/bin/node`
- Project AI Voice Chat sudah di-clone di `~/Documents/ai_voice`
- File `.env.local` sudah dikonfigurasi (lihat `.env.example`)

---

## 🏗️ Arsitektur

```
   macOS Boot / Login
         │
         ▼
   ┌──────────────────────────────────────────────────┐
   │  launchd (macOS service manager)                 │
   │  • LaunchAgent: com.luhut.ai-voice-chat          │
   │  • RunAtLoad=true  → mulai saat login            │
   │  • KeepAlive=true  → auto-restart jika crash     │
   └──────────────────────┬───────────────────────────┘
                          │
                          ▼
   ┌──────────────────────────────────────────────────┐
   │  /bin/sh ~/.local/bin/ai-voice-start.sh          │
   │  → cd ~/Documents/ai_voice                       │
   │  → node next start -p 3000                       │
   └──────────────────────┬───────────────────────────┘
                          │
                          ▼
   ┌──────────────────────────────────────────────────┐
   │  Next.js Production Server                       │
   │  http://localhost:3000                           │
   └──────────────────────────────────────────────────┘
```

### File yang terlibat

| File | Lokasi | Fungsi |
|---|---|---|
| `ai-voice-start.sh` | `~/.local/bin/` | Wrapper script (di luar `~/Documents` untuk menghindari TCC) |
| `com.luhut.ai-voice-chat.plist` | `~/Library/LaunchAgents/` | Konfigurasi launchd |
| `dev-server.log` | `~/.local/share/ai-voice-logs/` | Log stdout + stderr (di luar `~/Documents` untuk menghindari TCC) |

> [!IMPORTANT]
> Script wrapper dan log file **harus berada di luar `~/Documents`**. macOS Tahoe melindungi `~/Documents` via TCC (Transparency, Consent, and Control). launchd tidak bisa mengeksekusi script atau menulis log ke path yang TCC-protected, yang menyebabkan error `posix_spawn: Operation not permitted` (exit code 78).

---

## 📝 Step-by-Step Setup

### Step 1: Build production bundle

```bash
cd ~/Documents/ai_voice
npm run build
```

Ini menghasilkan folder `.next/` berisi optimized production build.

### Step 2: Buat wrapper script

```bash
mkdir -p ~/.local/bin

cat > ~/.local/bin/ai-voice-start.sh << 'SCRIPT'
#!/bin/sh
cd /Users/luhut/Documents/ai_voice
/usr/local/bin/node /Users/luhut/Documents/ai_voice/node_modules/next/dist/bin/next start -p 3000
SCRIPT

chmod +x ~/.local/bin/ai-voice-start.sh
```

> [!NOTE]
> Ganti `/Users/luhut` dengan username Anda jika berbeda.

### Step 3: Buat folder log

```bash
mkdir -p ~/.local/share/ai-voice-logs
```

### Step 4: Buat LaunchAgent plist

```bash
cat > /tmp/com.luhut.ai-voice-chat.plist << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.luhut.ai-voice-chat</string>

    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>/Users/luhut/.local/bin/ai-voice-start.sh</string>
    </array>

    <key>WorkingDirectory</key>
    <string>/Users/luhut</string>

    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
        <key>HOME</key>
        <string>/Users/luhut</string>
        <key>NODE_ENV</key>
        <string>production</string>
    </dict>

    <key>RunAtLoad</key>
    <true/>

    <key>KeepAlive</key>
    <true/>

    <key>StandardOutPath</key>
    <string>/Users/luhut/.local/share/ai-voice-logs/dev-server.log</string>

    <key>StandardErrorPath</key>
    <string>/Users/luhut/.local/share/ai-voice-logs/dev-server.log</string>

    <key>ThrottleInterval</key>
    <integer>10</integer>
</dict>
</plist>
EOF

# Copy via ditto (mencegah xattr issues)
ditto --norsrc --noqtn --noacl /tmp/com.luhut.ai-voice-chat.plist \
  ~/Library/LaunchAgents/com.luhut.ai-voice-chat.plist
```

### Step 5: Register & start service

```bash
# Hapus service lama jika ada
launchctl bootout gui/$(id -u)/com.luhut.ai-voice-chat 2>/dev/null

# Register & start service baru
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.luhut.ai-voice-chat.plist
```

### Step 6: Verifikasi

```bash
# Cek status service
launchctl print gui/$(id -u)/com.luhut.ai-voice-chat | grep -E "state|last exit"

# Cek port 3000
lsof -iTCP:3000 -sTCP:LISTEN

# Test HTTP
curl -sS -o /dev/null -w "HTTP %{http_code}\n" http://localhost:3000/
```

Output yang diharapkan:
```
state = running
last exit code = (never exited)

COMMAND  PID  USER   FD   TYPE  DEVICE  SIZE/OFF NODE NAME
node    XXXX luhut   XX  IPv6 XXXXXXX        0t0  TCP *:hbci (LISTEN)

HTTP 200
```

---

## 🔧 Manajemen Service

### Cek status
```bash
launchctl print gui/$(id -u)/com.luhut.ai-voice-chat | head -20
```

### Restart service
```bash
launchctl kickstart -k gui/$(id -u)/com.luhut.ai-voice-chat
```

### Stop service (sementara)
```bash
launchctl bootout gui/$(id -u)/com.luhut.ai-voice-chat
```

### Start service lagi setelah di-stop
```bash
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.luhut.ai-voice-chat.plist
```

### Hapus service permanen
```bash
launchctl bootout gui/$(id -u)/com.luhut.ai-voice-chat
rm ~/Library/LaunchAgents/com.luhut.ai-voice-chat.plist
```

### Lihat log
```bash
# Real-time
tail -f ~/.local/share/ai-voice-logs/dev-server.log

# 100 baris terakhir
tail -100 ~/.local/share/ai-voice-logs/dev-server.log
```

---

## 🔄 Update Setelah Ubah Kode

Karena service berjalan dalam **production mode** (`next start`), setiap perubahan kode memerlukan rebuild:

```bash
cd ~/Documents/ai_voice
npm run build
launchctl kickstart -k gui/$(id -u)/com.luhut.ai-voice-chat
```

> [!TIP]
> Simpan perintah ini sebagai alias untuk mempercepat workflow:
> ```bash
> echo 'alias ai-voice-rebuild="cd ~/Documents/ai_voice && npm run build && launchctl kickstart -k gui/\$(id -u)/com.luhut.ai-voice-chat"' >> ~/.zshrc
> source ~/.zshrc
> ```
> Setelah itu cukup jalankan `ai-voice-rebuild` di terminal.

---

## 🧪 Verifikasi Auto-Restart (KeepAlive)

Untuk memastikan service akan auto-restart jika crash:

```bash
# Dapatkan PID process node
PID=$(lsof -iTCP:3000 -sTCP:LISTEN | tail -1 | awk '{print $2}')
echo "Killing PID $PID..."
kill -9 $PID

# Tunggu ~10 detik (ThrottleInterval)
sleep 12

# Verifikasi service kembali
lsof -iTCP:3000 -sTCP:LISTEN
curl -sS -o /dev/null -w "HTTP %{http_code}\n" http://localhost:3000/
```

Service harus kembali online dengan PID baru dalam ~10 detik.

---

## 🐛 Troubleshooting

### Error: `exit code 78` / `posix_spawn: Operation not permitted`

**Penyebab**: Script wrapper atau log file berada di `~/Documents` (TCC-protected).

**Solusi**:
1. Pastikan `ai-voice-start.sh` ada di `~/.local/bin/` (bukan di `~/Documents/ai_voice/`)
2. Pastikan `StandardOutPath` dan `StandardErrorPath` di plist mengarah ke `~/.local/share/ai-voice-logs/` (bukan `~/Documents/`)

### Error: `exit code 126` (Permission denied)

**Penyebab**: Script tidak punya permission execute.

**Solusi**:
```bash
chmod +x ~/.local/bin/ai-voice-start.sh
```

### Service tidak start setelah reboot

**Penyebab kemungkinan**:
1. `RunAtLoad` tidak set ke `true` di plist
2. Plist file tidak ada di `~/Library/LaunchAgents/`
3. Path node binary berubah (cek `which node`)

**Debug**:
```bash
# Cek system log untuk error launchd
log show --predicate 'process == "launchd"' --last 5m | grep -i "ai-voice"

# Cek log service
cat ~/.local/share/ai-voice-logs/dev-server.log
```

### Port 3000 sudah digunakan

```bash
# Cek siapa yang pakai port 3000
lsof -iTCP:3000 -sTCP:LISTEN

# Kill process yang pakai port
kill -9 <PID>

# Restart service
launchctl kickstart -k gui/$(id -u)/com.luhut.ai-voice-chat
```

### Node binary tidak ditemukan

```bash
# Cek path node
which node

# Jauhkan path node di plist dan wrapper script sesuai dengan output which node
# Default: /usr/local/bin/node (Homebrew) atau /opt/homebrew/bin/node (Apple Silicon)
```

---

## 📊 Konfigurasi Plist Reference

| Key | Value | Fungsi |
|---|---|---|
| `Label` | `com.luhut.ai-voice-chat` | Identifier unik service |
| `ProgramArguments` | `/bin/sh` + script path | Command yang dijalankan |
| `WorkingDirectory` | `/Users/luhut` | Working directory (di luar `~/Documents`) |
| `RunAtLoad` | `true` | Mulai saat login/boot |
| `KeepAlive` | `true` | Auto-restart jika crash |
| `ThrottleInterval` | `10` | Jeda minimal antara restart (detik) |
| `StandardOutPath` | `~/.local/share/ai-voice-logs/dev-server.log` | Log stdout |
| `StandardErrorPath` | `~/.local/share/ai-voice-logs/dev-server.log` | Log stderr |
| `EnvironmentVariables` | `PATH`, `HOME`, `NODE_ENV=production` | Environment variables |

---

## 🔒 Catatan Keamanan TCC (macOS Tahoe 26+)

macOS Tahoe memperketat TCC protection pada folder berikut:
- `~/Documents`
- `~/Desktop`
- `~/Downloads`

launchd-spawned processes **tidak punya akses** ke folder-folder ini untuk:
- **Eksekusi script** (`posix_spawn` error)
- **Penulisan log file** (permission denied)

Solusinya: simpan semua file yang diakses launchd di lokasi yang tidak TCC-protected:
- `~/.local/bin/` — untuk wrapper script
- `~/.local/share/` — untuk log files
- `~/.config/` — untuk config files

Project code tetap aman di `~/Documents/ai_voice/` karena `cd` dan `node` (read access) bekerja — yang diblokir hanya **execute** dan **write** dari launchd context.

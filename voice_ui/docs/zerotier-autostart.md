# 🔗 ZeroTier Auto-Start di macOS

Panduan ini menjelaskan cara memastikan **ZeroTier** tetap berjalan dan terbuka secara otomatis ketika Macbook di-restart atau dinyalakan kembali.

---

## 📋 Prasyarat

- ZeroTier One sudah terinstall
- Sudah join ke network ZeroTier
- macOS (dikonfirmasi pada macOS Tahoe 26.5)

---

## 🏗️ Arsitektur

ZeroTier di macOS terdiri dari **dua komponen** yang berjalan terpisah:

```
   macOS Boot
      │
      ├──────────────────────────────────────────────────┐
      ▼                                                   ▼
   ┌────────────────────────────────┐   ┌────────────────────────────────────┐
   │  ZeroTier Daemon               │   │  ZeroTier GUI App                  │
   │  (zerotier-one, runs as root)  │   │  (ZeroTier.app, menubar icon)      │
   │                                │   │                                    │
   │  LaunchDaemon:                 │   │  LaunchAgent:                      │
   │  com.zerotier.one.plist        │   │  com.luhut.zerotier-gui.plist      │
   │  • RunAtLoad=true              │   │  • RunAtLoad=true                  │
   │  • KeepAlive=true              │   │  • Opens ZeroTier.app at login     │
   │  • Auto-restart jika crash     │   │                                    │
   │                                │   │  + Login Item (osascript)          │
   │  → VPN connectivity            │   │  → Menubar icon, network management │
   │  → Network: 10.40.14.26/24     │   │                                    │
   └────────────────────────────────┘   └────────────────────────────────────┘
```

### Komponen 1: Daemon (VPN Service)

Daemon `zerotier-one` adalah komponen yang menyediakan konektivitas VPN. Ini berjalan sebagai **root** via **LaunchDaemon** di `/Library/LaunchDaemons/com.zerotier.one.plist`.

Daemon ini **sudah dikonfigurasi auto-start** oleh installer ZeroTier:
- `RunAtLoad=true` → mulai saat boot
- `KeepAlive=true` → auto-restart jika crash
- Network join bersifat persistent → auto-connect saat daemon start

### Komponen 2: GUI App (Menubar Icon)

GUI app `ZeroTier.app` adalah menubar icon untuk management. Ini **tidak auto-start** secara default — perlu ditambahkan ke login items atau LaunchAgent.

---

## 🔧 Setup Auto-Start GUI App

### Step 1: Tambah ke Login Items (macOS Settings)

```bash
osascript -e 'tell application "System Events" to make login item at end with properties {path:"/Users/luhut/Desktop/ZeroTier.app", hidden:false}'
```

Verifikasi:
```bash
osascript -e 'tell application "System Events" to get the name of every login item'
# Output harus mencakup: ZeroTier
```

### Step 2: Buat LaunchAgent (backup method)

Login items via osascript mungkin tidak reliable di macOS Tahoe. LaunchAgent adalah method yang lebih robust:

```bash
cat > /tmp/com.luhut.zerotier-gui.plist << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.luhut.zerotier-gui</string>

    <key>ProgramArguments</key>
    <array>
        <string>/usr/bin/open</string>
        <string>-a</string>
        <string>/Users/luhut/Desktop/ZeroTier.app</string>
    </array>

    <key>RunAtLoad</key>
    <true/>

    <key>StandardOutPath</key>
    <string>/Users/luhut/.local/share/ai-voice-logs/zerotier-gui.log</string>

    <key>StandardErrorPath</key>
    <string>/Users/luhut/.local/share/ai-voice-logs/zerotier-gui.log</string>
</dict>
</plist>
EOF

# Copy via ditto (mencegah xattr issues)
ditto --norsrc --noqtn --noacl /tmp/com.luhut.zerotier-gui.plist \
  ~/Library/LaunchAgents/com.luhut.zerotier-gui.plist

# Register & start
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.luhut.zerotier-gui.plist
```

> [!NOTE]
> Ganti `/Users/luhut` dengan username Anda jika berbeda. Pastikan path ke `ZeroTier.app` sesuai dengan lokasi instalasi.

### Step 3: Verifikasi

```bash
# Cek daemon status (VPN connectivity)
zerotier-cli info
# Output: 200 info <node_id> <version> ONLINE

zerotier-cli listnetworks
# Output: 200 listnetworks ... OK PRIVATE ... <ip>/24

# Cek GUI app running
ps aux | grep "ZeroTier.app" | grep -v grep
# Output: /Users/luhut/Desktop/ZeroTier.app/Contents/MacOS/ZeroTier

# Cek LaunchAgent status
launchctl print gui/$(id -u)/com.luhut.zerotier-gui | grep state
# Output: state = not running (normal — open command exits after launching app)

# Test konektivitas ke server di network ZeroTier
curl -sS -o /dev/null -w "HTTP %{http_code}\n" http://10.40.14.68:30000/
```

---

## 🔧 Manajemen Service

### Cek status daemon
```bash
sudo launchctl print system/com.zerotier.one | grep -E "state|last exit"
```

### Restart daemon
```bash
sudo launchctl kickstart -k system/com.zerotier.one
```

### Stop daemon (sementara)
```bash
sudo launchctl bootout system/com.zerotier.one
```

### Start daemon lagi
```bash
sudo launchctl bootstrap system /Library/LaunchDaemons/com.zerotier.one.plist
```

### Restart GUI app
```bash
pkill -f "ZeroTier.app/Contents/MacOS/ZeroTier"
launchctl kickstart -k gui/$(id -u)/com.luhut.zerotier-gui
```

### Hapus GUI auto-start
```bash
# Remove LaunchAgent
launchctl bootout gui/$(id -u)/com.luhut.zerotier-gui
rm ~/Library/LaunchAgents/com.luhut.zerotier-gui.plist

# Remove login item
osascript -e 'tell application "System Events" to delete login item "ZeroTier"'
```

---

## 🐛 Troubleshooting

### Daemon tidak auto-start setelah reboot

**Cek apakah daemon disabled di Background Task Manager (BTM)**:
```bash
sfltool dumpbtm | grep -A5 "zerotier"
```

Jika `Disposition` tidak menunjukkan `enabled, allowed`, buka:
- **System Settings → General → Login Items & Extensions**
- Cari "ZeroTier" atau "launch.sh"
- Aktifkan toggle-nya

**Reload daemon manual**:
```bash
sudo launchctl bootout system/com.zerotier.one 2>/dev/null
sudo launchctl bootstrap system /Library/LaunchDaemons/com.zerotier.one.plist
```

### Network tidak connect setelah daemon start

```bash
# Cek status network
zerotier-cli listnetworks

# Jika status ACCESS_DENIED, join ulang network
zerotier-cli join <network_id>

# Jika status NOT_FOUND, cek koneksi internet
ping my.zerotier.com

# Jika status PORT_ERROR, reload network extension
sudo launchctl kickstart -k system/com.zerotier.one
```

### GUI app tidak terbuka setelah reboot

```bash
# Cek LaunchAgent status
launchctl print gui/$(id -u)/com.luhut.zerotier-gui

# Cek login items
osascript -e 'tell application "System Events" to get the name of every login item'

# Manual start
open -a /Users/luhut/Desktop/ZeroTier.app
```

### PORT_ERROR (network extension tidak load)

Pada macOS High Sierra+, user harus approve ZeroTier network extension:

1. Buka **System Settings → Privacy & Security → Security**
2. Cari pesan tentang ZeroTier extension
3. Click **Allow**
4. Restart daemon:
   ```bash
   sudo launchctl kickstart -k system/com.zerotier.one
   ```

---

## 📊 Reference

### File yang terlibat

| File | Lokasi | Fungsi |
|---|---|---|
| `com.zerotier.one.plist` | `/Library/LaunchDaemons/` | Daemon config (auto-installed by ZeroTier) |
| `com.luhut.zerotier-gui.plist` | `~/Library/LaunchAgents/` | GUI app auto-start (user setup) |
| `launch.sh` | `/Library/Application Support/ZeroTier/One/` | Daemon wrapper script |
| `zerotier-one` | `/Library/Application Support/ZeroTier/One/` | Daemon binary |
| `networks.d/*.conf` | `/Library/Application Support/ZeroTier/One/` | Network configs (persistent) |

### Daemon plist config (com.zerotier.one.plist)

| Key | Value | Fungsi |
|---|---|---|
| `Label` | `com.zerotier.one` | Identifier unik |
| `ProgramArguments` | `launch.sh` | Script yang menjalankan `zerotier-one` |
| `UserName` | `root` | Run as root (butuh akses network) |
| `RunAtLoad` | `true` | Mulai saat boot |
| `KeepAlive` | `true` | Auto-restart jika crash |
| `WorkingDirectory` | `/Library/Application Support/ZeroTier/One/` | Working directory |

### GUI LaunchAgent config (com.luhut.zerotier-gui.plist)

| Key | Value | Fungsi |
|---|---|---|
| `Label` | `com.luhut.zerotier-gui` | Identifier unik |
| `ProgramArguments` | `open -a ZeroTier.app` | Buka GUI app |
| `RunAtLoad` | `true` | Mulai saat login |

---

## 💡 Catatan Penting

1. **Daemon vs GUI**: Daemon (`zerotier-one`) menyediakan VPN connectivity. GUI app hanya untuk management via menubar icon. VPN tetap berjalan walaupun GUI ditutup.

2. **Network persistence**: Network yang sudah di-join bersifat persistent — disimpan di `networks.d/*.conf` dan auto-connect saat daemon start. Tidak perlu re-join setelah reboot.

3. **BTM approval**: Pada macOS Tahoe (26+), LaunchDaemons dari third-party developers perlu di-approve di **System Settings → General → Login Items & Extensions**. Jika daemon tidak auto-start setelah reboot, cek pengaturan ini.

4. **Dua method auto-start GUI**: Login items (osascript) dan LaunchAgent berfungsi sebagai double-ensure. Jika salah satu gagal, yang lain backup.

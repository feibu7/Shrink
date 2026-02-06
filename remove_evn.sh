#!/bin/bash

echo "[*] Start restoring environment..."

# 恢复 /usr/bin/ld
if [ -L /usr/bin/ld ]; then
    echo "[+] Removing symbolic link /usr/bin/ld"
    sudo rm /usr/bin/ld
fi

if [ -f /usr/bin/ld-orig ]; then
    echo "[+] Restoring original ld"
    sudo mv /usr/bin/ld-orig /usr/bin/ld
else
    echo "[!] Backup ld-orig not found, cannot restore original ld"
fi

# 移除 /usr/bin/psc 和 /usr/bin/psc++
for bin in psc psc++; do
    if [ -L /usr/bin/$bin ]; then
        echo "[+] Removing symbolic link /usr/bin/$bin"
        sudo rm /usr/bin/$bin
    else
        echo "[*] /usr/bin/$bin is not a symlink or already removed"
    fi
done

echo "[✓] Environment restored."


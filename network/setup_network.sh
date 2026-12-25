#!/bin/sh
# Requirement 5 - Network & endpoint defence for the SecureVault lab server.
#
# Two layers, because they see different things:
#   1. UFW firewall (Layer 3/4): default-deny incoming. Only HTTPS from the
#      lab subnet and SSH from the admin workstation can reach the server.
#   2. arpwatch (Layer 2): ARP spoofing never touches a firewalled port, so
#      the firewall cannot see it. arpwatch watches IP-to-MAC mappings and
#      logs "changed ethernet address" / "flip flop" when poisoning happens.
#
# Run on the Ubuntu server VM as root:  sudo sh network/setup_network.sh
# Lab addressing: server 192.168.56.106, admin host 192.168.56.1,
# Kali tester 192.168.56.102, interface enp0s3.
set -e

# --- 1. Firewall policy -----------------------------------------------------
ufw default deny incoming
ufw default allow outgoing
# HTTPS only from the isolated lab network
ufw allow from 192.168.56.0/24 to any port 443 proto tcp
# SSH only from the admin workstation, never from the tester/Kali machine
ufw allow from 192.168.56.1 to any port 22 proto tcp
ufw --force enable
ufw status verbose

# --- 2. ARP-spoofing detection ---------------------------------------------
# arpwatch ships a systemd template unit; enable it on the lab interface.
systemctl enable --now arpwatch@enp0s3
systemctl status arpwatch@enp0s3 --no-pager

echo
echo "Verify from Kali:        nmap 192.168.56.106   (expect only 443/tcp open)"
echo "Watch detection live:    sudo journalctl -u arpwatch@enp0s3 -f"
echo "Check past detections:   sudo journalctl -u arpwatch@enp0s3 --no-pager | grep -i 'changed\\|flip'"

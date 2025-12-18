#!/usr/bin/env bash
set -euo pipefail

mkdir -p custom_tests

# A) external→external (TTL 3)
cat > custom_tests/A_param.in <<'EOF'
01:02:03:04:05:06
192.168.10.0/24
src_prt:1234, dst_port:5678
EOF
cat > custom_tests/A_packets.in <<'EOF'
1.1.1.1|8.8.8.8|3|5000|9999|8888|7|aa bb cc dd
EOF

# B) local→external (TTL 2) — NIC 192.168.10.0, rewrite src
cat > custom_tests/B_param.in <<'EOF'
01:02:03:04:05:06
192.168.10.0/24
src_prt:1234, dst_port:5678
EOF
cat > custom_tests/B_packets.in <<'EOF'
192.168.10.99|8.8.4.4|2|6000|9999|8888|10|01 02 03 04 05
EOF

# C) local→local (TTL 5) — goes to RQ
cat > custom_tests/C_param.in <<'EOF'
01:02:03:04:05:06
192.168.10.0/24
src_prt:1234, dst_port:5678
EOF
cat > custom_tests/C_packets.in <<'EOF'
192.168.10.50|192.168.10.123|5|7000|2000|1000|0|de ad be ef
EOF

# D) to NIC IP — L4 write (no TTL change). Port 1234->5678, write 8 bytes at index 0
cat > custom_tests/D_param.in <<'EOF'
01:02:03:04:05:06
192.168.10.0/24
src_prt:1234, dst_port:5678
EOF
cat > custom_tests/D_packets.in <<'EOF'
9.9.9.9|192.168.10.0|64|1234|5678|1234|0|11 22 33 44 55 66 77 88
EOF

# E) TTL=1 forward — both lines must drop (no RQ/TQ)
cat > custom_tests/E_param.in <<'EOF'
01:02:03:04:05:06
192.168.10.0/24
src_prt:1234, dst_port:5678
EOF
cat > custom_tests/E_packets.in <<'EOF'
8.8.8.8|1.1.1.1|1|9000|9999|8888|2|aa bb
192.168.10.99|1.1.1.1|1|9000|9999|8888|2|aa bb
EOF

# F) mask /0 — everything local → RQ, TTL-1
cat > custom_tests/F_param.in <<'EOF'
01:02:03:04:05:06
192.168.10.0/0
src_prt:1234, dst_port:5678
EOF
cat > custom_tests/F_packets.in <<'EOF'
1.1.1.1|8.8.8.8|9|4000|1|2|3|0a 0b 0c
EOF

# G) mask /32 — only exact NIC IP is local → TQ
cat > custom_tests/G_param.in <<'EOF'
01:02:03:04:05:06
192.168.10.0/32
src_prt:1234, dst_port:5678
EOF
cat > custom_tests/G_packets.in <<'EOF'
192.168.10.0|192.168.10.1|4|2222|3|4|5|ff
EOF

# H) L2 frame w/ wrong L2 checksum but correct dst MAC → should pass to L3
cat > custom_tests/H_param.in <<'EOF'
01:02:03:04:05:06
192.168.10.0/24
src_prt:1234, dst_port:5678
EOF
cat > custom_tests/H_packets.in <<'EOF'
aa:bb:cc:dd:ee:ff|01:02:03:04:05:06|1.2.3.4|5.6.7.8|3|1111|5678|1234|16|aa bb cc dd ee ff 00 11|0
EOF

# I) L4 write near end (index 60, 6 bytes) — should clamp at 64
cat > custom_tests/I_param.in <<'EOF'
01:02:03:04:05:06
192.168.10.0/24
src_prt:1234, dst_port:5678
EOF
cat > custom_tests/I_packets.in <<'EOF'
10.0.0.2|192.168.10.0|10|3333|5678|1234|60|a1 a2 a3 a4 a5 a6
EOF

# Runner
cat > custom_tests/run_custom.sh <<'EOF'
#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."
make -B >/dev/null
echo "Running custom tests..."
for t in A B C D E F G H I; do
  echo "=== $t ==="
  ./nic_sim.exe custom_tests/${t}_param.in custom_tests/${t}_packets.in > custom_tests/out_${t}.txt
  nl -ba custom_tests/out_${t}.txt | sed -n '1,120p'
  echo
done
EOF
chmod +x custom_tests/run_custom.sh

echo "custom_tests created. run:  bash custom_tests/run_custom.sh"

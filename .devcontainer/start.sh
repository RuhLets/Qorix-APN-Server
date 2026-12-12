#!/bin/bash
if ! pgrep -f "python.*main.py" > /dev/null 2>&1; then
  nohup python main.py \
    --host 0.0.0.0 \
    --port 1812 \
    --acct-port 1813 \
    --web-port 5000 \
    --subnet 10.0.0.0/24 \
    --secret radius-secret-2026 \
    --admin-user admin \
    --admin-pass admin123 \
    > /tmp/pyradius.log 2>&1 &
  sleep 2
fi

echo "========================================================"
echo "  PyRadius AAA Server & IPAM Portal is running!"
echo "  Web Panel : Port 5000 (Open from the Ports tab)"
echo "  Login     : admin / admin123"
echo "  Logs      : tail -f /tmp/pyradius.log"
echo "========================================================"

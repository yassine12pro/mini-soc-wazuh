#!/bin/bash
sed -i "s/<address>MANAGER_IP<\/address>/<address>wazuh.manager<\/address>/" /var/ossec/etc/ossec.conf

touch /var/log/auth.log
/usr/sbin/sshd -D -e 2>&1 | while IFS= read -r line; do echo "$(date '+%b %e %H:%M:%S') web-victim sshd[$$]: $line"; done >> /var/log/auth.log &
service nginx start

/var/ossec/bin/wazuh-control start

tail -f /var/log/auth.log /var/ossec/logs/ossec.log 2>/dev/null
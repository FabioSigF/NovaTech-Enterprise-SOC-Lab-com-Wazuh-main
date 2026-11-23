#!/usr/bin/env bash
# Fase 0 - Servidor web da NovaTech (somente srv-web01)
set -euo pipefail

dnf install -y nginx
systemctl enable --now nginx
firewall-cmd --permanent --add-service=http
firewall-cmd --reload

cat > /usr/share/nginx/html/index.html << 'EOF'
<!DOCTYPE html>
<html lang="pt-BR">
<head><meta charset="utf-8"><title>NovaTech Ltda.</title></head>
<body><h1>Portal interno NovaTech</h1><p>Ambiente de laboratório.</p></body>
</html>
EOF

curl -I http://localhost

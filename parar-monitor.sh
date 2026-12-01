#!/usr/bin/env bash
# Para o monitor agora (o túnel de acesso remoto é encerrado junto).
# Ele volta a iniciar quando o computador reiniciar.
# Para desativar de vez:  systemctl --user disable --now monitor-link
systemctl --user stop monitor-link
rm -f "${LINKMON_HOME:-$HOME/.monitor_link}/cloudflared.pid"
echo "Monitor parado."

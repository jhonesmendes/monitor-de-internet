#!/usr/bin/env bash
# Instala/reinicia o Monitor de Internet no Linux como serviço systemd do usuário:
# inicia sozinho com o computador (mesmo sem fazer login), reinicia se cair,
# e cria o atalho "Monitor de Internet" no menu e na Área de Trabalho.
# Depois de atualizar o programa, rode este arquivo de novo para reiniciá-lo.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVICE=monitor-link
PORT="${LINKMON_PORT:-8765}"
DATA="${LINKMON_HOME:-$HOME/.monitor_link}"
UNIT_DIR="$HOME/.config/systemd/user"
APPS_DIR="$HOME/.local/share/applications"

PY="$(command -v python3 || true)"
if [ -z "$PY" ] || ! "$PY" -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
  echo "ERRO: é preciso Python 3.10 ou mais recente (sudo apt install python3)."
  exit 1
fi
command -v ping >/dev/null || echo "Aviso: comando 'ping' não encontrado; o teste do roteador ficará desligado (sudo apt install iputils-ping)."

echo "Registrando o serviço $SERVICE..."
mkdir -p "$UNIT_DIR"
cat > "$UNIT_DIR/$SERVICE.service" <<EOF
[Unit]
Description=Monitor de Internet (monitor_link)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$DIR
ExecStart=$PY $DIR/monitor_link.py --background
Restart=always
RestartSec=10
Environment=LINKMON_HOME=$DATA
Environment=LINKMON_PORT=$PORT

[Install]
WantedBy=default.target
EOF

systemctl --user daemon-reload
systemctl --user enable "$SERVICE" >/dev/null 2>&1
systemctl --user restart "$SERVICE"

# Sem "linger" o serviço só roda enquanto o usuário estiver logado.
if [ "$(loginctl show-user "$USER" -p Linger --value 2>/dev/null)" != "yes" ]; then
  if loginctl enable-linger "$USER" 2>/dev/null || sudo loginctl enable-linger "$USER"; then
    echo "Início automático com o computador ligado (sem precisar de login): ativado."
  else
    echo "Aviso: não consegui ativar o início sem login. Rode: sudo loginctl enable-linger $USER"
  fi
fi

echo "Criando o atalho 'Monitor de Internet'..."
ICON="$("$PY" "$DIR/monitor_link.py" --write-icon 2>/dev/null || true)"
mkdir -p "$APPS_DIR"
DESKTOP_FILE="$APPS_DIR/monitor-link.desktop"
cat > "$DESKTOP_FILE" <<EOF
[Desktop Entry]
Type=Application
Name=Monitor de Internet
Comment=Abre o painel do monitor de link
Exec=xdg-open http://127.0.0.1:$PORT
Icon=${ICON:-network-wired}
Terminal=false
Categories=Network;Monitor;
EOF
chmod +x "$DESKTOP_FILE"
DESK="$(xdg-user-dir DESKTOP 2>/dev/null || echo "$HOME/Desktop")"
if [ -d "$DESK" ]; then
  cp "$DESKTOP_FILE" "$DESK/"
  chmod +x "$DESK/monitor-link.desktop"
  gio set "$DESK/monitor-link.desktop" metadata::trusted true 2>/dev/null || true
fi

printf "Aguardando o painel responder"
for _ in $(seq 1 20); do
  if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then
    echo " ok."
    echo
    echo "Pronto! Painel: http://127.0.0.1:$PORT"
    echo "Dados em: $DATA"
    echo "Para parar: ./parar-monitor.sh   |   Zerar histórico: ./limpar-dados.sh"
    if [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
      xdg-open "http://127.0.0.1:$PORT" >/dev/null 2>&1 &
    fi
    exit 0
  fi
  printf "."
  sleep 1
done
echo
echo "ERRO: o monitor não respondeu. Veja: journalctl --user -u $SERVICE -n 50  e  $DATA/monitor.log"
exit 1

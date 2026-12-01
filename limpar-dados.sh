#!/usr/bin/env bash
# Zera o histórico do monitor (medições, ocorrências, speed tests, UniFi, fila de avisos e log)
# para começar a monitorar do zero. As CONFIGURAÇÕES são mantidas.
# Os dados antigos NÃO são apagados: vão para uma pasta de backup com data e hora.
set -uo pipefail

DATA="${LINKMON_HOME:-$HOME/.monitor_link}"
FILES=(monitor.db monitor.db-wal monitor.db-shm monitor.log monitor.log.1 monitor.log.2 monitor.log.3)

if [ ! -e "$DATA/monitor.db" ] && [ ! -e "$DATA/monitor.log" ]; then
  echo "Nenhum dado encontrado em \"$DATA\". Nada para limpar."
  exit 0
fi

cat <<'EOF'

 ===============================================================
  LIMPAR DADOS DO MONITOR
 ===============================================================
  Será zerado: medições, ocorrências, testes de velocidade,
  histórico UniFi, avisos pendentes e o arquivo de log.

  Será mantido: todas as configurações (provedor, destinos,
  e-mail/Telegram/ntfy, UniFi, acesso remoto e senhas).

  Os dados atuais vão para uma pasta de backup (não são apagados).
 ===============================================================

EOF
read -r -p "Confirmar limpeza? [S/N] " ans
case "$ans" in
  [Ss]*) ;;
  *) echo "Cancelado. Nada foi alterado."; exit 0 ;;
esac

echo "Parando o monitor..."
systemctl --user stop monitor-link 2>/dev/null
rm -f "$DATA/cloudflared.pid"

BK="$DATA/backup/$(date +%Y-%m-%d_%H-%M-%S)"
mkdir -p "$BK"
for f in "${FILES[@]}"; do
  [ -e "$DATA/$f" ] && mv -f "$DATA/$f" "$BK/"
done

echo "Iniciando o monitor com os dados zerados..."
systemctl --user start monitor-link || echo "Aviso: não consegui iniciar o serviço. Rode ./instalar-linux.sh"

echo
echo "Pronto! O monitoramento recomeçou do zero."
echo "Backup dos dados antigos: \"$BK\""
echo "Para liberar espaço, você pode apagar a pasta \"$DATA/backup\" quando quiser."

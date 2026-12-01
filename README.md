# Monitor de Internet

Monitor de qualidade do link de internet que funciona como "dedo-duro" da operadora: mede o link o tempo todo, separa falha da operadora de problema na rede local, avisa quando cai e gera relatório mensal para reclamação.

Um único arquivo Python, sem dependências obrigatórias, com painel web local em `http://127.0.0.1:8765`.

## O que faz

- **Testes simultâneos em vários destinos** (Cloudflare, Google, Quad9, OpenDNS, AdGuard — editáveis), com rajadas de conexões TCP: mede **perda de pacotes, latência e jitter**.
- **Testa o roteador (ping) e o DNS** para classificar cada falha: queda do link, falha de rota, falha de DNS, perda, latência, jitter, ou **problema na rede local** (que não conta contra a operadora).
- **Pega oscilações intermitentes**: abre ocorrência quando N de M ciclos falham e só fecha após ciclos bons seguidos.
- **Avisos por e-mail, Telegram e ntfy**, com fila persistente: o aviso gerado durante a queda é entregue quando o link volta.
- **Teste de velocidade** (Speedtest da Ookla, se instalado, ou Cloudflare) comparado com a velocidade contratada.
- **Equipamentos UniFi**: lê o controlador e avisa quando um AP/switch fica desconectado, **isolado**, sem resposta ou travado.
- **Relatório mensal** imprimível (PDF) e exportação CSV: disponibilidade, quedas com duração, velocidade × plano e metodologia.
- **Acesso remoto opcional** pelo túnel gratuito da Cloudflare, sempre com senha e somente leitura por padrão.

## Instalação

Requer Python 3.10 ou mais recente.

**Windows:** dê duplo clique em `Iniciar Monitor.bat`. Ele registra o monitor para iniciar com o Windows em segundo plano, cria o atalho na Área de Trabalho e oferece instalar o Speedtest da Ookla e o `cloudflared` (opcionais).

**Linux:** `./instalar-linux.sh` (serviço systemd do usuário, inicia com o computador).

Depois, abra o painel e configure em **Configurações**: nome do provedor, velocidade contratada, canais de aviso e, se quiser, UniFi e acesso remoto.

| Arquivo | Para quê |
|---|---|
| `Iniciar Monitor.bat` / `instalar-linux.sh` | Instala ou reinicia o monitor |
| `Parar Monitor.bat` / `parar-monitor.sh` | Para o monitor |
| `Limpar Dados.bat` / `limpar-dados.sh` | Zera o histórico (com backup), mantendo as configurações |

O passo a passo completo está em [LEIA-ME.txt](LEIA-ME.txt).

## Dados e segurança

- Configurações, banco de dados e log ficam em `~/.monitor_link` (`%USERPROFILE%\.monitor_link` no Windows), **fora do projeto**.
- Senhas e tokens vão para o cofre de credenciais do sistema quando o pacote `keyring` está instalado.
- O painel só aceita acesso do próprio computador e recusa comandos vindos de outros sites. O acesso remoto exige senha (guardada como hash PBKDF2).

As medições não substituem a ferramenta oficial da operadora; servidores e carga da rede influenciam os resultados.

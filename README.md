# Documentação do Firewall

> **Estado atual (pós-ajustes):** 2026-12-22 14:00:54 `-03:00` (baseline capturado; regras persistidas inalteradas desde então)
> **Documentação atualizada:** 2026-12-22 16:10 `-03:00` (inclui [§12](#12-abertura-dinâmica-de-portas-para-o-app-p2p-host))
> **Captura inicial (antes dos ajustes):** 2026-12-22 13:43:23 `-03:00`
> **Escopo:** regras ativas no kernel (IPv4 e IPv6), arquivos de persistência, tradução `iptables` → `nftables`, configuração do backend `iptables-nft`, alterações aplicadas em 22/12 e configuração de abertura dinâmica de portas para o app P2P no host.
> **Fontes de evidência:** [`firewall-live-dump.txt`](firewall-live-dump.txt) (baseline final, 14:00:54), [`firewall-apply-log.txt`](firewall-apply-log.txt) (1ª etapa, 13:52:22), [`firewall-apply-log-2.txt`](firewall-apply-log-2.txt) (2ª etapa, 14:00:20), [`firewall-p2p-setup-log.txt`](firewall-p2p-setup-log.txt) (configuração do launcher dinâmico) e [`firewall-live-dump-p2p-active.txt`](firewall-live-dump-p2p-active.txt) (dump ao vivo com o app P2P aberto, 16:10:11, contendo as regras dinâmicas ativas).

---

## 1. Visão geral

O firewall é **escrito e mantido em sintaxe `iptables`**, mas **executado sobre o backend `nf_tables`** (nftables) do kernel. Isso ocorre porque `/usr/bin/iptables` e `/usr/bin/ip6tables` são gerenciados pelo XBPS e apontam para `iptables-nft` (`xtables-nft-multi`), não para `iptables-legacy` (`xtables-legacy-multi`).

| Item | Valor observado |
| --- | --- |
| Sistema | Void Linux |
| `iptables` | `v1.8.13 (nf_tables)` |
| `ip6tables` | `v1.8.13 (nf_tables)` |
| `nftables` | `v1.1.5 (Commodore Bullmoose #6)` |
| Pacote de alternativas | `iptables-nft-1.8.13_1` instalado; `xbps-alternatives -l -g iptables` → `iptables-nft (current)` |
| `/usr/bin/iptables`, `iptables-save`, `iptables-restore`, `ip6tables*` | → `xtables-nft-multi` (via alternativa XBPS, desde 22/12 13:52) |
| `/usr/bin/iptables-legacy`, `ip6tables-legacy` | → `xtables-legacy-multi` (mantidos para inspeção) |
| Tabelas nft ativas | `ip filter`, `ip nat`, `ip6 filter`, `ip6 nat` (todas com aviso `managed by iptables-nft, do not touch!`) |
| Backend legacy | `iptables-legacy -S` e `ip6tables-legacy -S`: apenas políticas `ACCEPT`, sem regras |

> **Sobre o aviso `iptables-legacy tables present, use iptables-legacy-save to see them`:** ao inspecionar o backend legacy (`iptables-legacy -S`), os módulos `ip_tables`/`ip6_tables` são carregados e criam tabelas vazias (sem regras, políticas `ACCEPT`). A partir daí, `iptables-save`/`iptables -S` emitem esse aviso. Ele é **inofensivo**: toda a filtragem continua ocorrendo nas tabelas `nf_tables` (confirmado por `nft list tables` e pelas regras abaixo).

**Modelo de filtragem:** allowlist com política `DROP` em `INPUT`, `FORWARD` e `OUTPUT` para IPv4 e IPv6. O Docker injeta suas próprias cadeias nas tabelas `filter` e `nat`.

### Interfaces e parâmetros de rede na captura atual

| Interface | Estado | Endereços |
| --- | --- | --- |
| `lo` | up | `127.0.0.1/8`, `::1/128` |
| `wlp0s20f3` (Wi-Fi) | up | `192.168.0.4/24`, `2804:14c:65f0:4049:5f86:d334:7244:fe0b/64`, `fe80::.../64` |
| `docker0` | down | `172.17.0.1/16` |
| `enp2s0` | down | — |

| Sysctl | Valor | Efeito |
| --- | --- | --- |
| `net.ipv4.ip_forward` | `1` | Encaminhamento IPv4 habilitado no kernel (filtrado pelas cadeias `FORWARD`/`DOCKER-USER`) |
| `net.ipv6.conf.all.forwarding` | `0` | Encaminhamento IPv6 desabilitado |
| `net.ipv4.conf.all.rp_filter` | `0` | Sem validação de reverse-path filtering (decisão: manter `0` para não afetar `docker0`/roteamento assimétrico) |

**Resolvores DNS configurados:** `/etc/resolv.conf` (manual) = `1.1.1.1`, `8.8.8.8`; NetworkManager (IPv6) = `2606:4700:4700::1111`, `2001:4860:4860::8888`; gateway padrão = `192.168.0.1`.

---

## 2. Políticas padrão

| Tabela / família | Cadeia | Política | Contador de descartes na política (14:00:54) |
| --- | --- | --- | --- |
| `ip filter` | `INPUT` | `DROP` | 3 pacotes / 186 bytes |
| `ip filter` | `FORWARD` | `DROP` | 0 / 0 |
| `ip filter` | `OUTPUT` | `DROP` | 0 / 0 |
| `ip nat` | `PREROUTING`, `INPUT`, `OUTPUT`, `POSTROUTING` | `ACCEPT` | — |
| `ip6 filter` | `INPUT` | `DROP` | 0 / 0 |
| `ip6 filter` | `FORWARD` | `DROP` | 0 / 0 |
| `ip6 filter` | `OUTPUT` | `DROP` | 0 / 0 |
| `ip6 nat` | `PREROUTING`, `INPUT`, `OUTPUT`, `POSTROUTING` | `ACCEPT` | — |

Cadeias definidas pelo usuário/Docker em ambas as famílias: `DOCKER`, `DOCKER-BRIDGE`, `DOCKER-CT`, `DOCKER-FORWARD`, `DOCKER-INTERNAL`, `DOCKER-USER` (sem política própria; retorno à cadeia chamadora quando não há `jump`/`drop`).

---

## 3. Regras IPv4 (`iptables` / tabela `ip filter` e `ip nat`)

> Contadores de pacotes/bytes da captura de 14:00:54 (após a reaplicação das regras às 14:00:20).

### 3.1 `filter` → `INPUT` (ordem de avaliação)

| # | Correspondência | Ação | Finalidade | Pacotes |
| --- | --- | --- | --- | --- |
| 1 | `-i lo` | `ACCEPT` | Tráfego local (loopback) | 200 |
| 2 | `-m conntrack --ctstate RELATED,ESTABLISHED` | `ACCEPT` | Respostas e conexões já estabelecidas | 27 |
| 3 | `-p icmp -m icmp --icmp-type 8` | `ACCEPT` | `echo-request` (ping recebido) | 0 |
| 4 | `-p icmp -m icmp --icmp-type 3` | `ACCEPT` | `destination-unreachable` (inclusive `fragmentation-needed`, PMTU) | 0 |
| 5 | `-p tcp --dport 22 -m conntrack --ctstate NEW -m recent --set --name ssh-list --mask 255.255.255.255 --rsource` | *(sem `-j`, continua)* | Registra IP de origem de nova conexão SSH | 0 |
| 6 | `-p tcp --dport 22 -m conntrack --ctstate NEW -m recent --update --seconds 60 --hitcount 4 --name ssh-list --mask 255.255.255.255 --rsource` | `DROP` | Bloqueia origem com ≥ 4 tentativas em 60 s | 0 |
| 7 | `-p tcp --dport 22` | `ACCEPT` | Permite SSH dentro do limite acima | 0 |

> A política `DROP` descarta todo o restante (incluindo qualquer outra porta de entrada). Detalhes do mecanismo `recent` em [§6](#6-proteção-contra-força-bruta-no-ssh).

### 3.2 `filter` → `FORWARD`

| # | Correspondência | Ação | Finalidade |
| --- | --- | --- | --- |
| 1 | *(qualquer)* | `jump DOCKER-USER` | Primeiro ponto de extensão (política aplicada em 22/12, ver [§3.4](#34-cadeias-filter-do-docker-ipv4)) |
| 2 | *(qualquer)* | `jump DOCKER-FORWARD` | Regras de encaminhamento do Docker |
| 3 | `-m conntrack --ctstate RELATED,ESTABLISHED` | `ACCEPT` | Retorno de conexões estabelecidas/relacionadas |

Todos os contadores desta cadeia e o da política `DROP` estão em `0` na captura. A antiga regra inválida `-i lan -o wan -j ACCEPT` foi **removida** em 22/12 às 13:52.

### 3.3 `filter` → `OUTPUT`

| # | Correspondência | Ação | Finalidade | Pacotes |
| --- | --- | --- | --- | --- |
| 1 | `-o lo` | `ACCEPT` | Loopback | 200 |
| 2 | `-m conntrack --ctstate RELATED,ESTABLISHED` | `ACCEPT` | Conexões já estabelecidas/relacionadas | 8 |
| 3 | `-p icmp -m icmp --icmp-type 8` | `ACCEPT` | `echo-request` (ping de saída) | 0 |
| 4 | `-p icmp -m icmp --icmp-type 3` | `ACCEPT` | `destination-unreachable` (inclusive `fragmentation-needed`, PMTU) | 0 |
| 5 | `-p tcp --dport 22` | `ACCEPT` | SSH de saída | 0 |
| 6 | `-p tcp --dport 80` | `ACCEPT` | HTTP de saída | 0 |
| 7 | `-p tcp --dport 443` | `ACCEPT` | HTTPS de saída | 2 |
| 8 | `-d 1.1.1.1/32 -p udp --dport 53` | `ACCEPT` | DNS/UDP → Cloudflare | 19 |
| 9 | `-d 8.8.8.8/32 -p udp --dport 53` | `ACCEPT` | DNS/UDP → Google | 0 |
| 10 | `-d 1.1.1.1/32 -p tcp --dport 53` | `ACCEPT` | DNS/TCP → Cloudflare | 0 |
| 11 | `-d 8.8.8.8/32 -p tcp --dport 53` | `ACCEPT` | DNS/TCP → Google | 0 |
| 12 | `-p udp --dport 123` | `ACCEPT` | NTP | 0 |

> Restrição aplicada em 22/12 às 14:00: consultas DNS de saída só saem para `1.1.1.1` e `8.8.8.8`. Se os resolvores mudarem (ex.: DHCP/NetworkManager), estas regras precisam ser atualizadas.

### 3.4 Cadeias `filter` do Docker (IPv4)

| Cadeia | Regra | Ação | Finalidade |
| --- | --- | --- | --- |
| `DOCKER-FORWARD` | *(qualquer)* | `jump DOCKER-CT` | Conexões estabelecidas com `docker0` |
| `DOCKER-FORWARD` | *(qualquer)* | `jump DOCKER-INTERNAL` | Comunicação entre containers (vazia) |
| `DOCKER-FORWARD` | *(qualquer)* | `jump DOCKER-BRIDGE` | Repasse para a cadeia `DOCKER` |
| `DOCKER-FORWARD` | `-i docker0` | `ACCEPT` | Saída de containers para o exterior |
| `DOCKER-CT` | `-o docker0 -m conntrack --ctstate RELATED,ESTABLISHED` | `ACCEPT` | Retorno de tráfego dos containers |
| `DOCKER-BRIDGE` | `-o docker0` | `jump DOCKER` | Aplica filtro da cadeia `DOCKER` |
| `DOCKER` | `! -i docker0 -o docker0` | `DROP` | Impede acesso direto externo a containers via `docker0` (publicação deve passar por portas do Docker) |
| `DOCKER-USER` | `-m conntrack --ctstate RELATED,ESTABLISHED` | `ACCEPT` | Aceita retorno de conexões encaminhadas (primeira cadeia de `FORWARD`) |
| `DOCKER-USER` | `-i docker0 -o wlp0s20f3` | `ACCEPT` | Permite saída de containers da bridge padrão pela Wi-Fi |
| `DOCKER-USER` | `! -i docker0 -o docker0` | `DROP` | Antecipa o bloqueio de acesso externo direto ao `docker0` |
| `DOCKER-USER` | *(qualquer)* | `RETURN` | Devolve o pacote às cadeias seguintes (`DOCKER-FORWARD` / Docker), preservando bridges customizadas |
| `DOCKER-INTERNAL` | *(vazia)* | — | Reservada ao Docker |

> Política conservadora aplicada em `DOCKER-USER` às 14:00: não bloqueia redes customizadas do Docker (`br-*`), que continuam sendo avaliadas pelas regras injetadas pelo daemon após o `RETURN`.

### 3.5 `nat`

| Cadeia | Correspondência | Ação | Finalidade |
| --- | --- | --- | --- |
| `PREROUTING` | `-m addrtype --dst-type LOCAL` | `jump DOCKER` | Publicação de portas (`DNAT`) do Docker; cadeia `DOCKER` está vazia (sem portas publicadas) |
| `OUTPUT` | `! -d 127.0.0.0/8 -m addrtype --dst-type LOCAL` | `jump DOCKER` | Publicação de portas para tráfego originado na própria máquina |
| `POSTROUTING` | `-s 172.17.0.0/16 ! -o docker0` | `MASQUERADE` | NAT de saída para containers da bridge padrão do Docker |
| `POSTROUTING` | `-o wlp0s20f3` | `MASQUERADE` | NAT de saída (masquerade) de todo tráfego que sai pela Wi-Fi (14 pacotes / 882 bytes na captura) |

---

## 4. Regras IPv6 (`ip6tables` / tabela `ip6 filter` e `ip6 nat`)

### 4.1 `filter` → `INPUT`

| # | Correspondência | Ação | Finalidade | Pacotes |
| --- | --- | --- | --- | --- |
| 1 | `-i lo` | `ACCEPT` | Loopback | 0 |
| 2 | `-m conntrack --ctstate RELATED,ESTABLISHED` | `ACCEPT` | Conexões estabelecidas/relacionadas | 1.220 |
| 3 | `-p ipv6-icmp` | `ACCEPT` | **Todo** ICMPv6 (necessário para NDP, RA, PMTU etc.) | 5 |
| 4 | `-p tcp --dport 22 -m conntrack --ctstate NEW -m recent --set --name ssh6-list --mask ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff --rsource` | *(continua)* | Registra IPv6 de origem de nova conexão SSH | 0 |
| 5 | `-p tcp --dport 22 -m conntrack --ctstate NEW -m recent --update --seconds 60 --hitcount 4 --name ssh6-list --mask ffff:... --rsource` | `DROP` | Bloqueia origem IPv6 com ≥ 4 tentativas em 60 s | 0 |
| 6 | `-p tcp --dport 22` | `ACCEPT` | Permite SSH dentro do limite | 0 |

### 4.2 `filter` → `FORWARD`

| # | Correspondência | Ação | Finalidade |
| --- | --- | --- | --- |
| 1 | *(qualquer)* | `jump DOCKER-USER` | Extensão do Docker (vazia em IPv6) |
| 2 | *(qualquer)* | `jump DOCKER-FORWARD` | Cadeia do Docker (`DOCKER-CT`, `DOCKER-INTERNAL`, `DOCKER-BRIDGE` — todas vazias em IPv6) |

**Política: `DROP`** (endurecida em 22/12 às 13:52, alinhada ao IPv4; antes era `ACCEPT`). Reforço adicional: `net.ipv6.conf.all.forwarding = 0`.

### 4.3 `filter` → `OUTPUT`

`lo` e `conntrack` no início (reordenado em 22/12 às 13:52); DNS restrito aos resolvores IPv6 em 22/12 às 14:00.

| # | Correspondência | Ação | Finalidade | Pacotes |
| --- | --- | --- | --- | --- |
| 1 | `-o lo` | `ACCEPT` | Loopback | 0 |
| 2 | `-m conntrack --ctstate RELATED,ESTABLISHED` | `ACCEPT` | Conexões estabelecidas/relacionadas | 855 |
| 3 | `-p ipv6-icmp` | `ACCEPT` | Todo ICMPv6 de saída | 10 |
| 4 | `-p tcp --dport 22` | `ACCEPT` | SSH de saída | 0 |
| 5 | `-p tcp -m multiport --dports 80,443` | `ACCEPT` | HTTP/HTTPS de saída (regra única `multiport`) | 6 |
| 6 | `-d 2606:4700:4700::1111/128 -p udp --dport 53` | `ACCEPT` | DNS/UDP → Cloudflare | 0 |
| 7 | `-d 2001:4860:4860::8888/128 -p udp --dport 53` | `ACCEPT` | DNS/UDP → Google | 0 |
| 8 | `-d 2606:4700:4700::1111/128 -p tcp --dport 53` | `ACCEPT` | DNS/TCP → Cloudflare | 0 |
| 9 | `-d 2001:4860:4860::8888/128 -p tcp --dport 53` | `ACCEPT` | DNS/TCP → Google | 0 |
| 10 | `-p udp --dport 123` | `ACCEPT` | NTP | 0 |

### 4.4 `nat` (IPv6)

| Cadeia | Correspondência | Ação | Finalidade |
| --- | --- | --- | --- |
| `PREROUTING` | `-m addrtype --dst-type LOCAL` | `jump DOCKER` | Publicação de portas do Docker (cadeia `DOCKER` vazia) |
| `OUTPUT` | `! -d ::1/128 -m addrtype --dst-type LOCAL` | `jump DOCKER` | Publicação de portas para tráfego local |
| `POSTROUTING` | *(vazia)* | — | Sem `MASQUERADE` IPv6 |

---

## 5. Como o `iptables-nft` traduz para `nftables`

O `iptables-nft` **não gera expressões nftables "puras"**. Ele cria tabelas/cadeias nft com hooks e prioridades equivalentes e mantém os matches/targets antigos como **envelopes `xt match` / `xt target`** executados pelos módulos `xt_*` do kernel. É por isso que `nft list ruleset` mostra aviso de que as tabelas são gerenciadas pelo `iptables-nft` e não devem ser editadas diretamente com `nft`.

### 5.1 Estrutura gerada

| Conceito `iptables` | Resultado em `nft list ruleset` |
| --- | --- |
| Tabela `filter` (IPv4) | `table ip filter` |
| Tabela `nat` (IPv4) | `table ip nat` |
| Tabela `filter` (IPv6) | `table ip6 filter` |
| Tabela `nat` (IPv6) | `table ip6 nat` |
| `-P INPUT DROP` | `chain INPUT { type filter hook input priority filter; policy drop; }` |
| `-P FORWARD DROP` | `type filter hook forward priority filter; policy drop;` |
| `-P OUTPUT DROP` | `type filter hook output priority filter; policy drop;` |
| `nat PREROUTING` / `OUTPUT` | `type nat hook prerouting priority dstnat;` / `type nat hook output priority dstnat;` |
| `nat INPUT` / `POSTROUTING` | `type nat hook input priority srcnat;` / `type nat hook postrouting priority srcnat;` |
| `-j <CADEIA>` | `jump <CADEIA>` |
| `-j RETURN` | `return` |
| Contadores do `iptables-nft` | `counter packets X bytes Y` em cada regra |

> `nft list ruleset` ordena tabelas e cadeias internas de forma diferente; a **ordem de avaliação** é a das seções [§3](#3-regras-ipv4-iptables--tabela-ip-filter-e-ip-nat) e [§4](#4-regras-ipv6-ip6tables--tabela-ip6-filter-e-ip6-nat).

### 5.2 Tradução das correspondências e ações

| Sintaxe `iptables` | Expressão em `nft list ruleset` | Observação |
| --- | --- | --- |
| `-i lo`, `-o lo` | `iifname "lo"`, `oifname "lo"` | Tradução nativa |
| `-i docker0 -o wlp0s20f3` | `iifname "docker0" oifname "wlp0s20f3"` | Tradução nativa |
| `-m conntrack --ctstate RELATED,ESTABLISHED` | `xt match "conntrack" accept` | Permanece como módulo `xt_conntrack`, **não** vira `ct state ...` |
| `-p icmp -m icmp --icmp-type 8` / `3` | `ip protocol icmp xt match "icmp" accept` | Permanece como `xt_icmp`; o tipo ICMP fica dentro do `xt match` (ambas as regras aparecem idênticas no nft) |
| `-p tcp --dport 22` | `tcp dport 22 ... accept` | Tradução nativa |
| `-d 1.1.1.1/32 -p udp --dport 53` | `ip daddr 1.1.1.1 udp dport 53 ... accept` | Tradução nativa do endereço de destino |
| `-d 2606:4700:4700::1111/128 ...` | `ip6 daddr 2606:4700:4700::1111 ...` | Tradução nativa (IPv6) |
| `-m recent --name ssh-list ...` | `xt match "recent"` | Permanece como `xt_recent`; listas `ssh-list` / `ssh6-list` vivem no kernel |
| `-p ipv6-icmp` | `meta l4proto ipv6-icmp accept` | Tradução nativa |
| `-p tcp -m multiport --dports 80,443` | `meta l4proto tcp xt match "multiport" accept` | Permanece como `xt_multiport` |
| `-m addrtype --dst-type LOCAL` | `xt match "addrtype" jump DOCKER` | Permanece como `xt_addrtype` |
| `-j MASQUERADE` | `xt target "MASQUERADE"` | Permanece como `xt_MASQUERADE` |
| `! -i docker0 -o docker0` | `iifname != "docker0" oifname "docker0" drop` | Tradução nativa da negação |

**Implicação prática:** o gerenciamento deve ser feito com `iptables`/`ip6tables` (que falam com o backend nft) sem editar diretamente essas tabelas com `nft`. O `nft list ruleset` completo está no [Apêndice B](#apêndice-b-nft-list-ruleset-ativo).

---

## 6. Proteção contra força bruta no SSH

Ambas as famílias usam o módulo `recent` com a mesma lógica, em listas separadas:

| Família | Lista | Máscara | Janela | Limite |
| --- | --- | --- | --- | --- |
| IPv4 | `ssh-list` | `255.255.255.255` (`/32`) | 60 s | `hitcount 4` |
| IPv6 | `ssh6-list` | `ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff` (`/128`) | 60 s | `hitcount 4` |

**Fluxo para cada pacote TCP/22 com `ctstate NEW`:**

1. Regra `--set`: registra/atualiza o IP de origem na lista.
2. Regra `--update --seconds 60 --hitcount 4`: se o IP já atingiu 4 ocorrências na janela de 60 s, `DROP`; caso contrário, segue em frente.
3. Regra `--dport 22 -j ACCEPT`: permite a conexão.

Na prática, permite ~3 novas tentativas por IP em 60 s e bloqueia a partir da 4ª. Conexões `RELATED,ESTABLISHED` são aceitas antes, sem consumir o contador. A lógica foi **mantida intacta** (sem `hashlimit` nem `fail2ban`, conforme decisão do usuário).

**Limitações:** os contadores ficam apenas em memória do kernel (perdidos em reboot) e são por endereço de origem — não protege contra distribuição de tentativas entre muitos IPs nem limita largura de banda.

---

## 7. Docker e NAT

- O Docker (`docker-29.8.0_2` / `moby-29.8.0_2`) cria automaticamente as cadeias `DOCKER*`, gerencia o `FORWARD` e adiciona as regras de `nat PREROUTING`/`OUTPUT`/`POSTROUTING`.
- `DOCKER-USER` (IPv4) é o primeiro salto de `FORWARD` e agora contém a **política conservadora** da [§3.4](#34-cadeias-filter-do-docker-ipv4): aceita `RELATED,ESTABLISHED` e `docker0 → wlp0s20f3`, descarta `! -i docker0 → docker0`, e faz `RETURN` para não interferir em bridges customizadas.
- `nat POSTROUTING` (IPv4) faz `MASQUERADE` para `172.17.0.0/16` (rede padrão `docker0`) e para todo pacote que sai pela interface `wlp0s20f3`.
- `net.ipv4.ip_forward = 1` permite o encaminhamento no kernel, mas a política `DROP` em `FORWARD` (IPv4 e IPv6) restringe o que pode ser encaminhado.
- Em IPv6 não há `MASQUERADE` e o encaminhamento está desligado (`forwarding = 0`).
- **Interação com o boot:** como `/etc/sv/iptables` restaura `/etc/iptables/iptables.rules` (que inclui as cadeias `DOCKER*` no estado salvo), portas publicadas pelo Docker depois do boot podem precisar que o daemon Docker reaplique suas regras de `nat`/`DOCKER`.

---

## 8. Persistência, inicialização e operação

### 8.1 Arquivos de regras

| Arquivo | Gerado em | Conteúdo |
| --- | --- | --- |
| `/etc/iptables/iptables.rules` | 2026-12-22 14:00:20 | `iptables-save v1.8.13 (nf_tables)` — IPv4 (`filter` + `nat`), contadores de policy zerados |
| `/etc/iptables/ip6tables.rules` | 2026-12-22 14:00:20 | `ip6tables-save v1.8.13 (nf_tables)` — IPv6 (`filter` + `nat`), contadores de policy zerados |
| `/etc/iptables/*.bak-20261222-140020` | 2026-12-22 14:00:20 | Backup imediatamente anterior à 2ª etapa (DNS + `DOCKER-USER`) |
| `/etc/iptables/*.bak-20261222-135217` | 2026-12-22 13:52:17 | Backup do ruleset original, anterior à 1ª etapa |
| `/etc/nftables.conf` | — | **Não existe** |

**Verificação executada:** `diff` entre os arquivos salvos e `iptables-save`/`ip6tables-save` ao vivo (ignorando contadores e cabeçalho) → **sem divergência de regras**.

### 8.2 Alternativas XBPS (troca legacy → nft consolidada)

Antes dos ajustes, os symlinks haviam sido trocados manualmente enquanto a base do XBPS ainda apontava para `xtables-legacy-multi`. Em 22/12 às 13:52 foi instalado o pacote `iptables-nft-1.8.13_1` e selecionada a alternativa oficial:

```text
$ xbps-alternatives -l -g iptables
iptables
 - iptables-nft (current)
  - ip6tables:/usr/bin/xtables-nft-multi
  - ...
 - iptables
  - ip6tables:/usr/bin/xtables-legacy-multi
  - ...
```

Os 6 comandos (`iptables`, `iptables-save`, `iptables-restore`, `ip6tables`, `ip6tables-save`, `ip6tables-restore`) são agora gerenciados pelo XBPS e apontam para `xtables-nft-multi`. Nota: `xbps-alternatives -l iptables` (sem `-g`) mostra as alternativas **declaradas pelo pacote `iptables`** (legacy), não a seleção ativa; use `-l -g iptables` para ver o provedor atual.

### 8.3 Serviços runit

| Serviço | `run` | `finish` | Estado atual |
| --- | --- | --- | --- |
| `/etc/sv/iptables` | `iptables-restore -w 3 /etc/iptables/iptables.rules` (se o arquivo existir) | `/usr/libexec/iptables-flush` (limpa `filter mangle raw nat`, zera políticas para `ACCEPT`) | **Habilitado** em `/var/service/iptables`, `run: iptables: (pid 16712)` |
| `/etc/sv/nftables` | `nft -f /etc/nftables.conf` (sai com 0 se ausente) | `nft flush ruleset` (limpa **todas** as tabelas nft) | **Desabilitado** (manter assim) |

> **Atenção:** não habilitar `/etc/sv/nftables` enquanto o firewall for gerenciado por `iptables-nft`: o `finish` desse serviço executa `nft flush ruleset`, removendo também as tabelas criadas pelo `iptables-nft`.

### 8.4 Comandos úteis (referência — não executados com alteração)

```sh
# Inspeção (somente leitura)
sudo nft list ruleset
sudo iptables -S && sudo ip6tables -S
sudo iptables -L -n -v --line-numbers
sudo iptables-save && sudo ip6tables-save
xbps-alternatives -l -g iptables
sudo sv status iptables
sudo iptables-legacy -S          # vazio / ACCEPT (pode gerar aviso "legacy tables present")

# Restaurar explicitamente as regras salvas
sudo iptables-restore -w 3 /etc/iptables/iptables.rules
sudo ip6tables-restore -w 3 /etc/iptables/ip6tables.rules

# Salvar o estado atual (após editar regras)
sudo iptables-save > /etc/iptables/iptables.rules
sudo ip6tables-save > /etc/iptables/ip6tables.rules

# Reverter etapas anteriores
sudo iptables-restore -w 3 /etc/iptables/iptables.rules.bak-20261222-140020
sudo ip6tables-restore -w 3 /etc/iptables/ip6tables.rules.bak-20261222-140020
# ou voltar ao estado original (antes de todas as alterações):
sudo iptables-restore -w 3 /etc/iptables/iptables.rules.bak-20261222-135217
sudo ip6tables-restore -w 3 /etc/iptables/ip6tables.rules.bak-20261222-135217
```

---

## 9. Pontos de atenção permanentes

Itens observados no estado atual, **não alterados**:

1. **Allowlist de saída parcialmente ampla:** DNS (UDP/TCP 53) está fixado aos resolvores atuais, mas SSH/22, HTTP/80, HTTPS/443 e NTP/123 continuam liberados para qualquer IP/interface (exceto quando cobertos por `lo`/`conntrack`); não há fixação de interface de saída nem de usuário/grupo.
2. **`rp_filter = 0`:** sem proteção contra spoofing de endereço de origem. Mantido por decisão explícita para não afetar `docker0`/roteamento assimétrico; se a topologia mudar, reavaliar `2` (loose).
3. **Dependência de módulos `xt_*`:** a tradução para nftables mantém `xt match`/`xt target` (`conntrack`, `recent`, `icmp`, `addrtype`, `multiport`, `MASQUERADE`), portanto não é um ruleset nftables puro.
4. **Tabelas legacy vazias:** a inspeção com `iptables-legacy` carrega `ip_tables`/`ip6_tables` e gera o aviso `iptables-legacy tables present`; não há regras nem políticas restritivas lá.

---

## 10. Alterações aplicadas em 22/12/2026

### 10.1 Primeira etapa — 13:52 (log: [`firewall-apply-log.txt`](firewall-apply-log.txt))

| # | Alteração | Verificação |
| --- | --- | --- |
| 1 | Backup de `/etc/iptables/*.rules` (`.bak-20261222-135217`) | Arquivos criados |
| 2 | Removida regra morta `-A FORWARD -i lan -o wan -j ACCEPT` (IPv4) | Ausente em `iptables -S` e `nft list ruleset` |
| 3 | Adicionada `-p icmp --icmp-type 3 -j ACCEPT` em `INPUT` e `OUTPUT` (IPv4) | Presente como regra #4 em ambas; permite `destination-unreachable`/PMTU |
| 4 | Política `FORWARD` IPv6 alterada de `ACCEPT` para `DROP` | `:FORWARD DROP` e `policy drop` em `table ip6 filter` |
| 5 | `OUTPUT` IPv6 reordenada: `-o lo` (#1) e `conntrack` (#2) no início | Ordem confirmada em `ip6tables -S` e `nft list ruleset` |
| 6 | Instalado `iptables-nft-1.8.13_1` e selecionada alternativa `iptables-nft` | `xbps-alternatives -l -g iptables` → `iptables-nft (current)`; symlinks → `xtables-nft-multi` |
| 7 | Habilitado `/etc/sv/iptables` (link em `/var/service`), `nftables` desabilitado | `sv status iptables` → `run: iptables: (pid 16712)` |
| 8 | Rulesets reaplicados atomicamente e salvos | `diff` saved vs live: sem divergência; `iptables -V` → `nf_tables` |
| 9 | Proteção SSH (`recent`, `ssh-list`/`ssh6-list`, 60 s / 4 hits) preservada | Regras idênticas às originais em INPUT |

### 10.2 Segunda etapa — 14:00 (log: [`firewall-apply-log-2.txt`](firewall-apply-log-2.txt))

| # | Alteração | Verificação |
| --- | --- | --- |
| 1 | Novo backup de `/etc/iptables/*.rules` (`.bak-20261222-140020`) | Arquivos criados |
| 2 | DNS de saída IPv4 (UDP/TCP 53) restrito a `1.1.1.1/32` e `8.8.8.8/32` | Regras #8–#11 em `OUTPUT`; 19 pacotes aceitos em `1.1.1.1` UDP/53 |
| 3 | DNS de saída IPv6 (UDP/TCP 53) restrito a `2606:4700:4700::1111/128` e `2001:4860:4860::8888/128` | Regras #6–#9 em `OUTPUT` |
| 4 | Política conservadora em `DOCKER-USER` (IPv4) | 4 regras: `conntrack ACCEPT`, `docker0→wlp0s20f3 ACCEPT`, `!docker0→docker0 DROP`, `RETURN` |
| 5 | `rp_filter` avaliado e **mantido em `0`** (nenhuma alteração de sysctl) | `net.ipv4.conf.all.rp_filter = 0` |
| 6 | Teste funcional após a restrição de DNS | `getent ahostsv4`/`ahostsv6 example.com` resolveram; `curl -I https://example.com` → `HTTP/2 200` |
| 7 | Rulesets reaplicados atomicamente e salvos | `diff` saved vs live: sem divergência; `sv status iptables` ativo |

---

## 11. Sugestões restantes (não aplicadas)

- Restringir HTTP/HTTPS/SSH/NTP de `OUTPUT` por interface (`-o wlp0s20f3`), destino ou usuário/grupo (`-m owner`), preservando acesso do host a containers — não aplicado para não afetar bridges customizadas do Docker nem mudanças de rede.
- Restringir as regras dinâmicas de saída do app P2P ([§12](#12-abertura-dinâmica-de-portas-para-o-app-p2p-host)) ao UID dedicado do app via `-m owner --uid-owner` (Opção B), em vez de liberar `OUTPUT` novo para todo o host durante a execução — não aplicado; exige rodar o app sob usuário dedicado.
- Bloquear tráfego de `docker0` para a LAN local (`192.168.0.0/24`) em `DOCKER-USER`, caso containers não precisem acessar o gateway/serviços locais.
- Reavaliar `rp_filter` (`2` loose) se a topologia de rotas mudar.
- Caso o volume de tentativas SSH aumente, considerar `hashlimit` nativo ou `fail2ban` (com instalação de pacote adicional e autorização específica).

---

## 12. Abertura dinâmica de portas para o app P2P (host)

O app P2P roda **no host** (fora do Docker) e precisa de:

- **Entrada** na porta fixa `22692` (TCP e UDP — UDP é usado por DHT/µTP);
- **Saída** para peers/trackers em portas TCP/UDP arbitrárias, além do DNS já permitido ([§3.3](#33-filter--output)) e do ICMPv6 ([§4.3](#43-filter--output)).

Como o modelo é allowlist com `DROP` em `INPUT` e `OUTPUT` (IPv4 e IPv6), essas portas **não ficam abertas permanentemente**. Em vez disso, um wrapper de usuário abre as regras **somente enquanto o app estiver em execução** e as remove ao fechar.

### 12.1 Regras dinâmicas (não persistidas)

Aplicadas com `iptables` e `ip6tables`, sempre por acréscimo (`-A`, preservando a ordem das regras base) e removidas com `-D`:

| Cadeia | Regra | Finalidade |
| --- | --- | --- |
| `INPUT` (IPv4 e IPv6) | `-p tcp --dport 22692 -j ACCEPT` | Conexões TCP de entrada de peers |
| `INPUT` (IPv4 e IPv6) | `-p udp --dport 22692 -j ACCEPT` | DHT/µTP e peers UDP de entrada |
| `OUTPUT` (IPv4 e IPv6) | `-p tcp -m conntrack --ctstate NEW -j ACCEPT` | Conexões TCP de saída para peers/trackers |
| `OUTPUT` (IPv4 e IPv6) | `-p udp -m conntrack --ctstate NEW -j ACCEPT` | Consultas UDP a trackers/DHT |

Verificação de idempotência: antes de cada `-A`, o guardião testa `-C` com a mesma regra para não duplicar entradas se já existirem.

**Importante:** essas regras vivem apenas no kernel durante a sessão. Elas **não** são gravadas em `/etc/iptables/iptables.rules` nem `/etc/iptables/ip6tables.rules`, não sobrevivem a reboot e são removidas pelo guardião mesmo que o app encerre de forma anormal.

### 12.2 Arquivos instalados no usuário

| Arquivo | Função |
| --- | --- |
| `~/.local/bin/p2p-fw` | Wrapper sem privilégio: dispara o guardião via `pkexec`, aguarda o sinal de prontidão e inicia o app P2P em primeiro plano, repassando `%U` (magnet/torrent). |
| `~/.local/bin/p2p-fw-guard` | Guardião executado como `root` via `pkexec`: adiciona as 4 regras por família, sinaliza prontidão, monitora o PID do wrapper e executa a limpeza no `EXIT`/`HUP`/`INT`/`TERM`. |
| `~/.local/share/applications/<id-do-app>.desktop` | Override local do lançador do app P2P no XFCE (cópia do entry do sistema com `Exec` apontando para `~/.local/bin/p2p-fw %U`); mantém ícone, `StartupWMClass`, `MimeType` e traduções. |

> O arquivo `.desktop` mantém o identificador original do aplicativo para que o XFCE e as associações de torrent/magnet continuem funcionando; a documentação deste repositório refere-se a ele apenas como **app P2P**.

### 12.3 Fluxo de execução

1. Usuário abre o app P2P pelo menu do XFCE (ou clica em um link/torrent associado).
2. O wrapper chama `pkexec ~/.local/bin/p2p-fw-guard 22692 <PID-do-wrapper> <arquivo-de-prontidão>`; o agente `xfce-polkit` solicita a senha de administrador **uma única vez** (ação `org.freedesktop.policykit.exec`, `auth_admin`).
3. O guardião adiciona as regras de [§12.1](#121-regras-dinâmicas-não-persistidas) em IPv4 e IPv6 e cria o arquivo de sinalização em `/tmp/opencode/`; só então o wrapper inicia o app P2P **como usuário normal** (nunca como root).
4. Durante a execução, o guardião reafirma as regras a cada segundo (via `-C`, idempotente) e, ao fechar, **só remove as regras se não houver outro guardião do mesmo app ativo** — evitando que o fechamento de uma instância antiga apague as regras de uma nova (corrida observada em dois lançamentos seguidos).
5. Quando o app fecha, o wrapper termina → o guardião detecta que o PID monitorado não existe mais → remove as regras e encerra. Não há segundo pedido de senha.

Se a autenticação for cancelada ou as regras falharem, o wrapper aborta e **não inicia** o app (evitando rodar sem rede P2P).

### 12.4 Implicações e limitações

- **Exposição durante a execução:** as regras de `OUTPUT` com `ctstate NEW` liberam TCP/UDP para **qualquer destino do host**, não apenas para o processo do app P2P (limitação do iptables: `-m owner` não se aplica a tráfego de entrada e exige usuário dedicado). Fora da janela de execução, o firewall volta exatamente ao baseline de [§3](#3-regras-ipv4-iptables--tabela-ip-filter-e-ip-nat) e [§4](#4-regras-ipv6-ip6tables--tabela-ip6-filter-e-ip6-nat).
- **Privilégio:** o guardião roda como root por `pkexec`; o arquivo fica em `~/.local/bin` (gravável pelo usuário), o que é aceitável porque o usuário já pertence ao grupo `wheel` ([§8.2](#82-alternativas-xbps-troca-legacy--nft-consolidada)). Para um endurecimento, o guardião pode ser instalado em `/usr/local/bin` com propriedade `root:root`.
- **Abertura por linha de comando:** iniciar o binário diretamente no terminal não aciona o wrapper; use o lançador do XFCE ou `~/.local/bin/p2p-fw`.
- **Roteador/UPnP:** a liberação é somente local; encaminhamento de porta no roteador é configuração separada.
- **Porta:** precisa estar fixa em `22692` nas configurações do app P2P (TCP e UDP) para coincidir com as regras.

### 12.5 Estado da validação

- **Executado e verificado (configuração):** criação/renomeação dos scripts, correção do caminho interno do guardião após a renomeação, `bash -n` (sintaxe OK), override do `.desktop` e `update-desktop-database ~/.local/share/applications` (sem erros). Registro em [`firewall-p2p-setup-log.txt`](firewall-p2p-setup-log.txt).
- **Validado ao vivo pelo usuário (2026-12-22):** com o app P2P aberto via launcher XFCE, `iptables -S`/`ip6tables -S` mostraram as 4 regras por família (`INPUT` TCP/UDP `22692` e `OUTPUT` TCP/UDP `ctstate NEW`). Após fechar o app, os mesmos filtros não retornaram regras (apenas os avisos conhecidos do backend legacy). O estado com o app aberto foi capturado em [`firewall-live-dump-p2p-active.txt`](firewall-live-dump-p2p-active.txt) (16:10:11, 408 linhas, sem erros de permissão), enquanto [`firewall-live-dump.txt`](firewall-live-dump.txt) e os logs das etapas 1 e 2 permanecem como **baseline de 14:00:54**.
- **Como conferir após o primeiro lançamento:**

```sh
sudo iptables -S | grep 22692
sudo ip6tables -S | grep 22692
sudo iptables -S OUTPUT | grep 'ctstate NEW'
sudo ip6tables -S OUTPUT | grep 'ctstate NEW'
```

E, após fechar o app P2P, os mesmos comandos devem retornar vazio (sem regras residuais).

---

## Apêndice A — Rulesets persistidos em `/etc/iptables/`

<details>
<summary>IPv4 — <code>/etc/iptables/iptables.rules</code> (14:00:20)</summary>

```text
# Generated by iptables-save v1.8.13 (nf_tables) on Tue Dec 22 14:00:20 2026
*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT DROP [0:0]
:DOCKER - [0:0]
:DOCKER-BRIDGE - [0:0]
:DOCKER-CT - [0:0]
:DOCKER-FORWARD - [0:0]
:DOCKER-INTERNAL - [0:0]
:DOCKER-USER - [0:0]
-A INPUT -i lo -j ACCEPT
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p icmp -m icmp --icmp-type 8 -j ACCEPT
-A INPUT -p icmp -m icmp --icmp-type 3 -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -m recent --set --name ssh-list --mask 255.255.255.255 --rsource
-A INPUT -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -m recent --update --seconds 60 --hitcount 4 --name ssh-list --mask 255.255.255.255 --rsource -j DROP
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A FORWARD -j DOCKER-USER
-A FORWARD -j DOCKER-FORWARD
-A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A OUTPUT -o lo -j ACCEPT
-A OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A OUTPUT -p icmp -m icmp --icmp-type 8 -j ACCEPT
-A OUTPUT -p icmp -m icmp --icmp-type 3 -j ACCEPT
-A OUTPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A OUTPUT -p tcp -m tcp --dport 80 -j ACCEPT
-A OUTPUT -p tcp -m tcp --dport 443 -j ACCEPT
-A OUTPUT -d 1.1.1.1/32 -p udp -m udp --dport 53 -j ACCEPT
-A OUTPUT -d 8.8.8.8/32 -p udp -m udp --dport 53 -j ACCEPT
-A OUTPUT -d 1.1.1.1/32 -p tcp -m tcp --dport 53 -j ACCEPT
-A OUTPUT -d 8.8.8.8/32 -p tcp -m tcp --dport 53 -j ACCEPT
-A OUTPUT -p udp -m udp --dport 123 -j ACCEPT
-A DOCKER ! -i docker0 -o docker0 -j DROP
-A DOCKER-BRIDGE -o docker0 -j DOCKER
-A DOCKER-CT -o docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A DOCKER-FORWARD -j DOCKER-CT
-A DOCKER-FORWARD -j DOCKER-INTERNAL
-A DOCKER-FORWARD -j DOCKER-BRIDGE
-A DOCKER-FORWARD -i docker0 -j ACCEPT
-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A DOCKER-USER -i docker0 -o wlp0s20f3 -j ACCEPT
-A DOCKER-USER ! -i docker0 -o docker0 -j DROP
-A DOCKER-USER -j RETURN
COMMIT
# Completed on Tue Dec 22 14:00:20 2026
# Generated by iptables-save v1.8.13 (nf_tables) on Tue Dec 22 14:00:20 2026
*nat
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
:DOCKER - [0:0]
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
-A OUTPUT ! -d 127.0.0.0/8 -m addrtype --dst-type LOCAL -j DOCKER
-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE
-A POSTROUTING -o wlp0s20f3 -j MASQUERADE
COMMIT
# Completed on Tue Dec 22 14:00:20 2026
```

</details>

<details>
<summary>IPv6 — <code>/etc/iptables/ip6tables.rules</code> (14:00:20)</summary>

```text
# Generated by ip6tables-save v1.8.13 (nf_tables) on Tue Dec 22 14:00:20 2026
*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT DROP [0:0]
:DOCKER - [0:0]
:DOCKER-BRIDGE - [0:0]
:DOCKER-CT - [0:0]
:DOCKER-FORWARD - [0:0]
:DOCKER-INTERNAL - [0:0]
:DOCKER-USER - [0:0]
-A INPUT -i lo -j ACCEPT
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p ipv6-icmp -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -m recent --set --name ssh6-list --mask ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff --rsource
-A INPUT -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -m recent --update --seconds 60 --hitcount 4 --name ssh6-list --mask ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff --rsource -j DROP
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A FORWARD -j DOCKER-USER
-A FORWARD -j DOCKER-FORWARD
-A OUTPUT -o lo -j ACCEPT
-A OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A OUTPUT -p ipv6-icmp -j ACCEPT
-A OUTPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A OUTPUT -p tcp -m multiport --dports 80,443 -j ACCEPT
-A OUTPUT -d 2606:4700:4700::1111/128 -p udp -m udp --dport 53 -j ACCEPT
-A OUTPUT -d 2001:4860:4860::8888/128 -p udp -m udp --dport 53 -j ACCEPT
-A OUTPUT -d 2606:4700:4700::1111/128 -p tcp -m tcp --dport 53 -j ACCEPT
-A OUTPUT -d 2001:4860:4860::8888/128 -p tcp -m tcp --dport 53 -j ACCEPT
-A OUTPUT -p udp -m udp --dport 123 -j ACCEPT
-A DOCKER-FORWARD -j DOCKER-CT
-A DOCKER-FORWARD -j DOCKER-INTERNAL
-A DOCKER-FORWARD -j DOCKER-BRIDGE
COMMIT
# Completed on Tue Dec 22 14:00:20 2026
# Generated by ip6tables-save v1.8.13 (nf_tables) on Tue Dec 22 14:00:20 2026
*nat
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
:DOCKER - [0:0]
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
-A OUTPUT ! -d ::1/128 -m addrtype --dst-type LOCAL -j DOCKER
COMMIT
# Completed on Tue Dec 22 14:00:20 2026
```

</details>

---

## Apêndice B: `nft list ruleset` ativo

<details>
<summary>Ruleset nftables completo (14:00:54, tradução gerada pelo iptables-nft)</summary>

```nft
# Warning: table ip filter is managed by iptables-nft, do not touch!
table ip filter {
	chain INPUT {
		type filter hook input priority filter; policy drop;
		iifname "lo" counter packets 200 bytes 31761 accept
		xt match "conntrack" counter packets 27 bytes 3600 accept
		ip protocol icmp xt match "icmp" counter packets 0 bytes 0 accept
		ip protocol icmp xt match "icmp" counter packets 0 bytes 0 accept
		tcp dport 22 xt match "conntrack" xt match "recent" counter packets 0 bytes 0
		tcp dport 22 xt match "conntrack" xt match "recent" counter packets 0 bytes 0 drop
		tcp dport 22 counter packets 0 bytes 0 accept
	}

	chain FORWARD {
		type filter hook forward priority filter; policy drop;
		counter packets 0 bytes 0 jump DOCKER-USER
		counter packets 0 bytes 0 jump DOCKER-FORWARD
		xt match "conntrack" counter packets 0 bytes 0 accept
	}

	chain OUTPUT {
		type filter hook output priority filter; policy drop;
		oifname "lo" counter packets 200 bytes 31761 accept
		xt match "conntrack" counter packets 8 bytes 649 accept
		ip protocol icmp xt match "icmp" counter packets 0 bytes 0 accept
		ip protocol icmp xt match "icmp" counter packets 0 bytes 0 accept
		tcp dport 22 counter packets 0 bytes 0 accept
		tcp dport 80 counter packets 0 bytes 0 accept
		tcp dport 443 counter packets 2 bytes 120 accept
		ip daddr 1.1.1.1 udp dport 53 counter packets 19 bytes 1231 accept
		ip daddr 8.8.8.8 udp dport 53 counter packets 0 bytes 0 accept
		ip daddr 1.1.1.1 tcp dport 53 counter packets 0 bytes 0 accept
		ip daddr 8.8.8.8 tcp dport 53 counter packets 0 bytes 0 accept
		udp dport 123 counter packets 0 bytes 0 accept
	}

	chain DOCKER {
		iifname != "docker0" oifname "docker0" counter packets 0 bytes 0 drop
	}

	chain DOCKER-BRIDGE {
		oifname "docker0" counter packets 0 bytes 0 jump DOCKER
	}

	chain DOCKER-CT {
		oifname "docker0" xt match "conntrack" counter packets 0 bytes 0 accept
	}

	chain DOCKER-FORWARD {
		counter packets 0 bytes 0 jump DOCKER-CT
		counter packets 0 bytes 0 jump DOCKER-INTERNAL
		counter packets 0 bytes 0 jump DOCKER-BRIDGE
		iifname "docker0" counter packets 0 bytes 0 accept
	}

	chain DOCKER-INTERNAL {
	}

	chain DOCKER-USER {
		xt match "conntrack" counter packets 0 bytes 0 accept
		iifname "docker0" oifname "wlp0s20f3" counter packets 0 bytes 0 accept
		iifname != "docker0" oifname "docker0" counter packets 0 bytes 0 drop
		counter packets 0 bytes 0 return
	}
}
# Warning: table ip nat is managed by iptables-nft, do not touch!
table ip nat {
	chain PREROUTING {
		type nat hook prerouting priority dstnat; policy accept;
		xt match "addrtype" counter packets 0 bytes 0 jump DOCKER
	}

	chain INPUT {
		type nat hook input priority srcnat; policy accept;
	}

	chain OUTPUT {
		type nat hook output priority dstnat; policy accept;
		ip daddr != 127.0.0.0/8 xt match "addrtype" counter packets 0 bytes 0 jump DOCKER
	}

	chain POSTROUTING {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr 172.17.0.0/16 oifname != "docker0" counter packets 0 bytes 0 xt target "MASQUERADE"
		oifname "wlp0s20f3" counter packets 14 bytes 882 xt target "MASQUERADE"
	}

	chain DOCKER {
	}
}
# Warning: table ip6 filter is managed by iptables-nft, do not touch!
table ip6 filter {
	chain INPUT {
		type filter hook input priority filter; policy drop;
		iifname "lo" counter packets 0 bytes 0 accept
		xt match "conntrack" counter packets 1220 bytes 7503703 accept
		meta l4proto ipv6-icmp counter packets 5 bytes 808 accept
		tcp dport 22 xt match "conntrack" xt match "recent" counter packets 0 bytes 0
		tcp dport 22 xt match "conntrack" xt match "recent" counter packets 0 bytes 0 drop
		tcp dport 22 counter packets 0 bytes 0 accept
	}

	chain FORWARD {
		type filter hook forward priority filter; policy drop;
		counter packets 0 bytes 0 jump DOCKER-USER
		counter packets 0 bytes 0 jump DOCKER-FORWARD
	}

	chain OUTPUT {
		type filter hook output priority filter; policy drop;
		oifname "lo" counter packets 0 bytes 0 accept
		xt match "conntrack" counter packets 855 bytes 493048 accept
		meta l4proto ipv6-icmp counter packets 10 bytes 880 accept
		tcp dport 22 counter packets 0 bytes 0 accept
		meta l4proto tcp xt match "multiport" counter packets 6 bytes 480 accept
		ip6 daddr 2606:4700:4700::1111 udp dport 53 counter packets 0 bytes 0 accept
		ip6 daddr 2001:4860:4860::8888 udp dport 53 counter packets 0 bytes 0 accept
		ip6 daddr 2606:4700:4700::1111 tcp dport 53 counter packets 0 bytes 0 accept
		ip6 daddr 2001:4860:4860::8888 tcp dport 53 counter packets 0 bytes 0 accept
		udp dport 123 counter packets 0 bytes 0 accept
	}

	chain DOCKER {
	}

	chain DOCKER-BRIDGE {
	}

	chain DOCKER-CT {
	}

	chain DOCKER-FORWARD {
		counter packets 0 bytes 0 jump DOCKER-CT
		counter packets 0 bytes 0 jump DOCKER-INTERNAL
		counter packets 0 bytes 0 jump DOCKER-BRIDGE
	}

	chain DOCKER-INTERNAL {
	}

	chain DOCKER-USER {
	}
}
# Warning: table ip6 nat is managed by iptables-nft, do not touch!
table ip6 nat {
	chain PREROUTING {
		type nat hook prerouting priority dstnat; policy accept;
		xt match "addrtype" counter packets 0 bytes 0 jump DOCKER
	}

	chain INPUT {
		type nat hook input priority srcnat; policy accept;
	}

	chain OUTPUT {
		type nat hook output priority dstnat; policy accept;
		ip6 daddr != ::1 xt match "addrtype" counter packets 0 bytes 0 jump DOCKER
	}

	chain POSTROUTING {
		type nat hook postrouting priority srcnat; policy accept;
	}

	chain DOCKER {
	}
}
```

</details>

# 🦉 HostOwl

**Um diário de segurança para Linux.** Ele anota quem tentou se conectar no seu computador, qual programa falou com qual endereço, cada consulta de DNS, logins, uso de root e mudanças nos arquivos do sistema. É um serviço, um arquivo de texto legível por assunto e um comando para ler.

[English](README.md)

```sh
curl -fsSL https://raw.githubusercontent.com/Kxinha/HostOwl/main/install.sh | HOSTOWL_LANG=pt sh
```

Depois digite `hostowl`:

```
HOSTOWL  2026-12-24   servico LIGADO

ALERTAS
  2026-12-24 21:14:03  ALERTA      Varredura de portas. 203.0.113.9 (internet) tentou 10 portas diferentes em menos de 1 minuto. Bloqueado
  2026-12-24 21:40:51  ALERTA      sshd. Failed password for root from 203.0.113.9 port 51122 ssh2

QUEM TENTOU ENTRAR  bloqueado 42, liberado 3
      31x  BLOQUEADO  203.0.113.9 (internet) porta 22
       8x  BLOQUEADO  192.168.0.1 (roteador) porta 5353
       3x  LIBERADO   192.168.0.20 (rede local) porta 25565

PROGRAMAS QUE USARAM A REDE
     212x  firefox
      37x  steam
       9x  curl

MUDANCAS NO SISTEMA  2
  21:20:10  PACOTE      [2026-12-24T21:20:08-0300] [ALPM] installed htop (3.5.1-1)
  21:22:47  PORTA       java server.jar abriu a porta 25565 TCP para a rede
```

## 👀 Ele observa, não bloqueia

Seu firewall continua trabalhando e o HostOwl não muda as regras dele. A maioria dos firewalls barra em silêncio. O HostOwl é a testemunha que anota o que aconteceu.

Não é antivírus nem sistema de prevenção de invasão. Se você quer permitir ou negar cada programa, veja o [OpenSnitch](https://github.com/evilsocket/opensnitch).

## 📦 Instalar

| Você quer | Comando |
|---|---|
| Instalar ou atualizar | `curl -fsSL https://raw.githubusercontent.com/Kxinha/HostOwl/main/install.sh \| HOSTOWL_LANG=pt sh` |
| O mesmo sem curl | `wget -qO- https://raw.githubusercontent.com/Kxinha/HostOwl/main/install.sh \| HOSTOWL_LANG=pt sh` |
| Baixar do GitLab | `curl -fsSL https://gitlab.com/kxinha/HostOwl/-/raw/main/install.sh \| HOSTOWL_MIRROR=gitlab HOSTOWL_LANG=pt sh` |
| Registros em inglês | `curl -fsSL https://raw.githubusercontent.com/Kxinha/HostOwl/main/install.sh \| HOSTOWL_LANG=en sh` |
| Registros em outro disco | `curl -fsSL https://raw.githubusercontent.com/Kxinha/HostOwl/main/install.sh \| HOSTOWL_DIR=/mnt/disco/hostowl sh` |
| Deixar um grupo ler | `curl -fsSL https://raw.githubusercontent.com/Kxinha/HostOwl/main/install.sh \| HOSTOWL_GROUP=adm sh` |
| Atualizar depois | `hostowl update` |
| Remover e guardar os registros | `hostowl uninstall` |
| Remover tudo | `hostowl uninstall --purge` |

Prefere ler antes de rodar? O [install.sh](install.sh) é um arquivo só, comentado. Você também pode clonar o repositório e rodar `sh install.sh --local`.

O instalador confere o SHA256 do download, pede root uma vez e só instala `python3`, `nftables` e `iproute2` se faltarem. Nada vem do pip.

### 🐧 Onde foi testado

Cada uma foi instalada, atacada, atualizada e removida pelo [tests/distros.sh](tests/distros.sh), com o próprio init rodando.

| Init | Distros |
|---|---|
| systemd | Arch, Debian 12 e 13, Ubuntu 18.04, 20.04, 22.04, 24.04 e 26.04, Fedora 43 e 45, AlmaLinux 8 e 9, openSUSE Leap 15.6 e Tumbleweed |
| OpenRC | Alpine |
| runit | Void |
| SysV init | Devuan |

Fedora 45 (SELinux ligado, firewalld) e Ubuntu 26.04 (ufw) também foram testados em máquinas virtuais com reinício de verdade. As derivadas delas devem funcionar igual. Em outras distros instale antes Python 3.6, nftables e iproute2. O instalador não funciona no NixOS. No Fedora imutável ele pede para você adicionar o `nftables` antes, se faltar.

## ⌨️ Comandos

| Comando | O que mostra |
|---|---|
| `hostowl` | Resumo de hoje |
| `hostowl dia 2026-12-24` | Resumo de outro dia |
| `hostowl vivo` | Tudo acontecendo na hora |
| `hostowl busca 203.0.113.9` | Toda linha com aquele endereço, site ou programa |

## 📒 O que fica anotado

| Arquivo | Conteúdo |
|---|---|
| 🚨 `alertas` | Só o que merece atenção. **Comece por ele** |
| 🚪 `entrada` | Quem tentou conectar, a porta e se o firewall deixou passar |
| 📤 `saida` | Qual programa falou com qual endereço ou site |
| 🔎 `dns` | Cada nome que o computador procurou e a resposta |
| 🔐 `sistema` | Logins, sudo, pkexec, ssh, kernel, firewall |
| 📡 `rede` | Roteador, servidores DNS, rotas e aparelhos vistos na rede local |
| 🧬 `mudancas` | Arquivos do sistema, pacotes, portas novas abertas, módulos do kernel |

Os arquivos ficam em `/var/log/hostowl/2026-12/2026-12-24-entrada.log` e assim por diante, em texto puro, prontos para o `grep`.

**Vira alerta** varredura de portas, conexão da internet que o firewall liberou, senha errada, roteador com MAC trocado, servidores DNS trocados, programa que abriu uma porta TCP nova, arquivo sensível alterado (como `/etc/passwd`, sudoers, chaves ssh, serviços do systemd, autostart), firewalld ou ufw desligado, e alguém apagando as regras do próprio HostOwl.

### Como ler sem se assustar

- **BLOQUEADO** quer dizer que o firewall fez o trabalho dele. TV, celular e roteador falam com a rede inteira o tempo todo.
- **LIBERADO** quer dizer que o firewall deixou passar. Não quer dizer que algum programa respondeu.
- **SOLTO** quase sempre é resto de uma conexão que um programa seu já fechou.
- **ECO** é o computador ouvindo o que ele mesmo mandou para a rede.
- **REPASSADO** é tráfego de containers e máquinas virtuais.
- `[+37 vezes desde 14:00:00]` é repetição igual. A primeira é escrita na hora e a contagem uma vez por hora.
- Atualizar o sistema muda muitos arquivos em `/etc`. Procure linhas `PACOTE` no mesmo horário em `mudancas`.

## ⚙️ Como funciona

```mermaid
flowchart TD
    A[🌍 Pacote novo] --> B[👁️ nftables, antes do firewall]
    B --> C{🧱 Seu firewall}
    C -->|passa| D[👁️ nftables, depois do firewall]
    C -->|barrado| X[⛔ nunca chega lá]
    D --> E[✅ LIBERADO]
    X --> F[🚫 BLOQUEADO]
    E --> H[🦉 HostOwl]
    F --> H
    G[🔎 respostas de DNS<br>📜 journal do sistema<br>📡 ip monitor<br>🧬 hash dos arquivos] --> H
    H --> I[📒 Arquivos de texto]
```

Ele olha cada conexão nova duas vezes, antes e depois do seu firewall. Se o pacote só apareceu na primeira, foi bloqueado. Por isso funciona com firewalld, ufw, iptables ou nftables puro sem mexer neles.

O programa é achado ligando o socket ao `/proc`. O nome dos sites vem das respostas de DNS. Os arquivos são conferidos a cada 10 minutos com SHA256, e portas e módulos do kernel a cada minuto.

### 🪶 Custo

Medido num desktop com Ryzen 7 9800X3D em uso normal:

| | |
|---|---|
| CPU | cerca de 0,3 % de um núcleo |
| Memória | cerca de 15 MB próprios mais os auxiliares (`journalctl`, `ip`), no máximo 200 MB contando cache de arquivo |
| Rede | cerca de 1 µs a mais na ida e volta, num link virtual |
| Enchente de 1,4 milhão de pacotes em 4 s | cerca de 1 s de CPU, e continuou funcionando |

No systemd o serviço roda com prioridade baixa e no máximo 25 % de um núcleo, então jogos e compilações vão na frente. A auditoria do kernel (`auditd`) não é usada de propósito, porque cobra um custo em cada chamada de sistema.

### 🔒 O próprio serviço

Ele precisa de root para ler o log do kernel e o `/proc`. No systemd fica só com três capabilities (`CAP_NET_ADMIN`, `CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE`), só pode escrever na pasta dos registros e é proibido de mandar qualquer coisa para a rede. Os outros inits não têm esse isolamento, neles é um serviço root comum.

## 🙈 O que ele não vê

- O que o **roteador** bloqueou antes de chegar no computador.
- O **conteúdo** das conexões. Só quem, quando, para onde e qual programa.
- Consultas de programas que usam **DNS criptografado** por conta própria, como alguns navegadores. A conexão ainda aparece em `saida`.
- Os segundos do boot antes de o serviço ligar. Os logins desse período são recuperados do journal, os pacotes não.
- Pacotes que o firewall joga fora muito cedo, como endereços falsificados pegos pelo filtro de caminho reverso do firewalld.
- O programa por trás de algumas conexões muito curtas. Elas aparecem como `conexao curta` ou com `(provavel)`.
- Numa enchente ele escreve no máximo 600 linhas por minuto em cada arquivo e diz quantas cortou.
- Sem systemd, os logins vêm de `/var/log/auth.log`, `secure` ou `messages`, então precisa haver um syslog rodando.
- **Quem já virou root** pode parar o serviço ou editar os registros. Num servidor, mande cópias para outra máquina.

## 🕵️ Privacidade

`dns` e `saida` mostram sites visitados, então trate a pasta como privada. Ela é do root. Se o seu usuário tem um grupo só dele, que é o padrão no Arch, Debian, Ubuntu e Fedora, ele também consegue ler. Qualquer outra pessoa precisa da senha de root. Nada sai do seu computador. Se outras pessoas usam o PC, avise que ele está lá.

## 🔧 Configuração

`/etc/hostowl.conf`, reinicie o serviço depois de mudar.

| Chave | Padrão | Significado |
|---|---|---|
| `dir` | `/var/log/hostowl` | Pasta dos registros. Para mudar, rode o instalador de novo com `HOSTOWL_DIR` |
| `language` | do sistema | `en` ou `pt` |
| `keep_days` | `365` | Registros mais velhos são apagados |
| `max_text_gb` | `5` | Limite de tamanho dos textos |
| `copy_journal` | `no` | `yes` também guarda cópias dos journals fechados do systemd |
| `max_journal_gb` | `20` | Limite de tamanho dessas cópias |
| `require_mount` | | O serviço não liga se este disco não estiver montado |
| `watch` | | Mais pastas para vigiar |
| `nflog_group` | `5705` | Grupo de log do kernel, caso outro programa use o mesmo |

## 🧪 Testes

```sh
python3 -I tests/unit.py     # lógica
tests/network.sh             # varredura, enchente, roteador falso e mais, em redes virtuais descartáveis
tests/distros.sh debian13    # instalação real num container podman sem root, sem nome roda todas
```

## Licença

[MIT](LICENSE)

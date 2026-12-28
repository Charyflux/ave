<img src="docs/ave.svg" width="100%" alt="AveBrowser Lite — Navegue. Feche. Esqueça.">

<div align="center">

**AveBrowser Lite 5.3.1 · Privacy Edition**

Electron 45.7.0 · Windows x64 · Linux x64 (AppImage/deb) · Experimental

[![Instalador Windows](https://github.com/Charyflux/ave/actions/workflows/windows.yml/badge.svg?branch=main)](https://github.com/Charyflux/ave/actions/workflows/windows.yml) [![Instalador Linux](https://github.com/Charyflux/ave/actions/workflows/linux.yml/badge.svg?branch=main)](https://github.com/Charyflux/ave/actions/workflows/linux.yml)

**[⬇ Baixar para Windows x64 (.exe)](https://github.com/Charyflux/ave/releases/download/v5.3.1/AveBrowser-Lite-5.3.1-setup-x64.exe)** · **[⬇ Baixar para Linux x64 (AppImage/.deb)](https://github.com/Charyflux/ave/releases/latest)** · [Todas as compilações](https://github.com/Charyflux/ave/actions)

[Instalação](#instalação) · [Primeiros passos](#primeiros-passos) · [Privacy Center](#privacy-center) · [AveWorkspace](#aveworkspace) · [Extensões](#extensões-locais-e-modo-desenvolvedor) · [Privacidade](#privacidade) · [Ajuda](#ajuda)

</div>

# AveBrowser Lite

O AveBrowser Lite é um navegador desktop experimental baseado em Electron/Chromium, desenvolvido por Charyflux para navegação com sessões temporárias, controle de permissões e organização de pesquisas e trabalhos em um único ambiente. A interface em português reúne o Privacy Center, o AveWorkspace e a área separada para testar extensões locais.

> [!IMPORTANT]
> O AveBrowser oferece controles locais de privacidade. Sites, provedores de internet e contas conectadas podem registrar sua atividade. O projeto não oferece garantia de anonimato, apagamento forense ou equivalência ao Tor Browser. A instalação Windows e a interface desta atualização ainda precisam de testes manuais.

## O que o navegador oferece

| Recurso | Descrição |
|---|---|
| Privacy Center | Métricas de bloqueios, quatro perfis de privacidade, permissões e renovação de sessão |
| Privacy Shield | Filtro de rastreadores, remoção de cabeçalhos de cookies de outros hosts e limpeza de parâmetros publicitários conhecidos |
| Sessão temporária | Abas privadas compartilham um perfil em memória, com cache HTTP persistente desativado |
| Proteção local contra phishing | Indicadores e avisos sobre alguns sinais de risco; consulta externa de reputação opcional conforme o perfil |
| AveWorkspace | 12 ferramentas para notas, evidências, relatórios, pesquisas e arquivos |
| Ave Data Scraper | Recolha local de tabelas, listas e links/imagens com exportação CSV, XLSX, JSON e cópia |
| Extensões locais | Carregamento de extensões confiáveis em perfil de desenvolvimento separado, no modo Padrão sem Tor |
| Rede | Configurações do sistema e compatibilidade pretendida com VPN externa; opção experimental de proxy local sem verificação da rota |

## Instalação

Documentação revisada em 28/12/2026.

### Qual opção escolher?

| Plataforma | Forma de instalação | Requisitos |
|---|---|---|
| Windows x64 | Instalador único `.exe` no GitHub Releases | Windows de 64 bits compatível com Electron 45, espaço livre em disco e conexão à internet |
| Windows x64 (desenvolvimento) | Executar ou compilar o código-fonte | Git, Node.js 24 com npm, terminal e internet |
| Linux | Executar o código-fonte em ambiente gráfico | Git, Node.js 24 com npm, sessão gráfica, bibliotecas de sistema requeridas pelo Electron e internet |
| macOS / Windows ARM64 | Sem instalador oficial neste repositório | Compatibilidade não validada |

Não é necessário instalar Git, Node.js, npm, Tor ou VPN para utilizar o instalador Windows já compilado. O Electron é incluído na distribuição. Para navegar em sites, é necessária uma conexão de rede. Não foram estabelecidos mínimos verificados de RAM, processador ou armazenamento; reserve espaço para instalar o programa.

### Windows x64

**Fazer download da versão 5.3 (Windows x64)**

1. Baixe diretamente [AveBrowser-Lite-5.3.1-setup-x64.exe](https://github.com/Charyflux/ave/releases/download/v5.3.1/AveBrowser-Lite-5.3.1-setup-x64.exe) na página oficial do projeto. Todas as ferramentas estão no mesmo instalador; não é necessário extrair ZIP nem instalar extensões separadamente.
2. Feche uma versão anterior do navegador, depois de preservar os trabalhos exportados.
3. Verifique a origem do ficheiro e faça uma verificação de segurança com o antivírus. O instalador experimental não possui assinatura digital. Não desative o antivírus ou o SmartScreen.
4. Execute o instalador, siga as etapas do assistente NSIS e escolha o diretório de instalação.
5. Abra **AveBrowser Lite** pelo atalho criado ou pelo menu Iniciar.

**[⬇ Página oficial de versões](https://github.com/Charyflux/ave/releases)**

#### Verificação opcional de integridade

Compare o SHA-256 do EXE com o valor indicado nas notas da versão do GitHub. No PowerShell:

```powershell
Get-FileHash -Algorithm SHA256 -Path ".\AveBrowser-Lite-5.3.1-setup-x64.exe"
```

A correspondência confirma integridade em relação ao ficheiro publicado, não uma assinatura digital.

#### Instalação pelo código-fonte no Windows

Use este procedimento para desenvolver, executar sem instalar ou gerar um instalador próprio.

1. Instale o [Git](https://git-scm.com/downloads) e o [Node.js 24](https://nodejs.org/) com npm.
2. Abra o PowerShell em uma pasta de trabalho e confira as versões.

```powershell
git --version
node --version
npm --version
```

3. Baixe o código e instale as dependências exatas definidas no arquivo de lock.

```powershell
git clone https://github.com/Charyflux/ave.git
cd ave
npm ci
npm test
```

4. Para abrir a interface, execute:

```powershell
npm start
```

5. Para gerar o instalador Windows x64, feche o aplicativo e execute:

```powershell
npm run build:win
```

O executável do instalador será gerado na pasta `dist`. O empacotamento usa Electron Builder e NSIS. O instalador resultante permanece experimental e sem assinatura digital.

### Linux

O projeto ainda não disponibiliza pacotes Linux prontos (AppImage, DEB ou RPM). Execute pelo código-fonte em uma sessão gráfica, como usuário comum.

1. Instale Git, Node.js 24 e npm pelos métodos oficiais adequados à sua distribuição.
2. Abra o terminal e confirme as versões.

```bash
git --version
node --version
npm --version
```

3. Clone o repositório, instale as dependências e execute os testes.

```bash
git clone https://github.com/Charyflux/ave.git
cd ave
npm ci
npm test
npm start
```

4. Nas próximas aberturas, acesse a pasta onde você clonou o repositório e execute `npm start` novamente. Mantenha o sandbox ativado e não execute como root.

### Atualização e desinstalação

- **Windows instalado:** feche o AveBrowser, preserve os trabalhos exportados, baixe o instalador .exe mais recente e siga as etapas do instalador. Se o Windows oferecer a opção, remova o aplicativo em Configurações → Aplicativos → Aplicativos instalados. Arquivos exportados, downloads e dados residuais podem permanecer.
- **Código-fonte:** feche o aplicativo, entre na sua cópia clonada sem alterações locais e execute:

```bash
git pull --ff-only
npm ci
npm test
npm start
```

O projeto não inclui um sistema de atualização automática. Consulte GitHub Releases para obter novos instaladores e faça backup de trabalhos antes de atualizar.

## Primeiros passos

1. **Abra o AveBrowser Lite.** A sessão começa no perfil Padrão, usando as configurações de rede do sistema por padrão.
2. Digite `https://example.org` na barra de endereços e pressione Enter. O botão ➜ também abre o endereço. O DuckDuckGo é usado para pesquisas pela barra nos perfis que permitem esse comando.
3. Clique em **＋** para criar uma aba, nas setas para voltar ou avançar e em **☆** para guardar um favorito temporário.
4. Clique no nome do **perfil ativo** no topo para abrir o Privacy Center. Escolha um perfil conforme a tabela abaixo. A troca pede confirmação e encerra a sessão.
5. Use **◈ Workspace** ou Ctrl+Shift+K para acessar as 12 ferramentas. Exporte trabalhos importantes antes de renovar a sessão.
6. Consulte o ícone **ⓘ** do topo para conhecer os recursos e limites. Abra o menu **⋮** no canto direito para acessar configurações, extensões, favoritos, histórico e **Limpar e sair**.

### Indicador de segurança da página

Clique no escudo da barra de endereço para verificar os sinais de risco detectados localmente. Antes de entrar em contas, pagar ou enviar dados, confirme o endereço e a identidade do site por um canal independente.

| Cor | Significado |
|---|---|
| Cinza | Ausência de análise |
| Verde | Nenhum sinal detectado pelas verificações locais |
| Amarelo | Atenção |
| Vermelho | Risco elevado |

Algumas grafias enganosas e envios HTTP sem criptografia na navegação principal geram avisos antes de prosseguir. A verificação de formulários ocorre no documento principal ao carregar e pode perder alterações posteriores. Há falsos positivos e falsos negativos; o verde não certifica o site. Quando permitida, a consulta de reputação envia o nome do site ao Google Safe Browsing, sem caminho ou parâmetros. Evite consultar domínios internos.

## Novidades da versão 5.3

- Extensões de recon e bug bounty do AveBrowser (AveOne Recon Pro, AveHunter, XSS Hunter, XSS WAF Bypass, IDOR Hunter, Endpoint Harvester, SecretLens e 8spider) agora acompanham o navegador e carregam automaticamente ao ativar o modo desenvolvedor, no perfil Padrão sem Tor.
- Ícones das extensões na barra de ferramentas, ao lado da barra de endereço, como no Chrome — clique abre o popup ancorado ao ícone, sem precisar abrir o painel Extensões.
- Instalador Linux x64 (AppImage e .deb) publicado junto com o Windows no GitHub Releases.

## Novidades da versão 5.2

- Menu nativo **⋮** no canto direito, com configurações e privacidade, extensões, favoritos, histórico, informações e Limpar e sair.
- Favoritos e histórico são submenus da sessão, sem ocupar a barra de navegação. Restrições de privacidade mantidas.
- Instalador Windows único, descarregável diretamente como EXE no GitHub Releases.

## Ave Data Scraper — introduzido na versão 5.1

Ferramenta nativa e independente, incluída no navegador: não é uma cópia da extensão Instant Data Scraper nem necessita de instalação adicional.

1. Abra uma página HTTP/HTTPS no perfil Padrão ou Privado e clique no ícone roxo de tabela ao lado das ferramentas do navegador.
2. A ferramenta identifica tabelas ou listas repetidas, apresenta uma pré-visualização e recolhe a primeira fonte. Escolha outra fonte e clique em **Usar fonte** para iniciar uma nova recolha.
3. No perfil Padrão (sem proxy obrigatório), escolha um link de próxima página da mesma origem ou utilize **Scroll automático**. Configure entre 1 e 10 etapas, com intervalo de 1 a 10 segundos. Use **Parar** para interromper.
4. Selecione as colunas e exporte CSV, Excel (.xlsx), JSON ou copie em formato tabulado. As primeiras 100 linhas são apresentadas na interface, mas toda a recolha (até 5.000 linhas, 8 MiB e 500 linhas por etapa) é exportável.
5. Fechar o painel descarta a recolha da memória. Os ficheiros exportados e a área de transferência são externos à sessão e permanecem no dispositivo.

A extração analisa o DOM do documento principal localmente, sem enviar a recolha a um serviço externo. Não utiliza formulários, cookies ou armazenamento como fonte. As linhas idênticas são deduplicadas; a paginação termina se a estrutura das colunas mudar. CSV e cópia protegem contra fórmulas iniciadas por caracteres especiais; XLSX utiliza células de texto. A ferramenta não é autorizada nos perfis Restrito/Amnésico ou com proxy obrigatório; no Privado, apenas a leitura manual é permitida.

A deteção é heurística: páginas com elementos virtuais, tabelas complexas, frames, botões de paginação exclusivamente JavaScript ou scroll em contentores específicos podem não ser suportadas. Não inclui o serviço de IA da extensão de terceiros. Recolha apenas dados para os quais tem autorização e respeite os termos dos sites.

## Novidades da versão 5.0

- **Ave Network Shield**: escolha o proxy local obrigatório em 127.0.0.1:9050 no Privacy Center. A configuração SOCKS5 não tem fallback direto; cada pedido de rede observado pela sessão é verificado pela resolução de proxy. A troca encerra sessões e ferramentas externas. O Tor não é incluído e não é iniciado automaticamente.
- **Verificar rota**: em modo proxy, consulta explicitamente o serviço oficial de verificação do Tor. Não guarda o IP devolvido. Uma confirmação só prova aquela consulta; não comprova DNS, WebRTC, todos os processos ou resistência a fingerprinting.
- **Amnésico**: partições de memória independentes por aba; JavaScript e WebGL desligados, permissões sensíveis negadas, ferramentas automáticas e downloads desativados. Limpeza após 15 minutos de inatividade por defeito. Sites dependentes de JavaScript podem não funcionar. Isolamento por aba não equivale a isolamento por primeira parte; navegações dentro da mesma aba podem partilhar dados.
- **CVE Scanner**: consultas NVD exclusivamente pela sessão Chromium, apenas no perfil Padrão sem proxy obrigatório e sem base local. A base local aceita JSON NVD 2.0 com até 24 MiB/20 mil registos; procura CPEs exatos em memória, não interpreta todos os intervalos/configurações e não garante cobertura. Não há base incluída. As correspondências são candidatos a verificar, não prova de vulnerabilidade.
- **Secure Vault**: encriptação de ficheiros até 16 MiB via AES-256-GCM (salt e nonce aleatórios, chave derivada por scrypt). Palavra-passe com mínimo de 12 caracteres. Não substitui ficheiros existentes, não apaga o original e não recupera senhas. Exportações desencriptadas permanecem no disco.
- **Portable**: edição Windows sem instalação; não impede arquivos temporários do sistema, swap, backups ou registros de rede.
- **Privacy Center**: estado real do perfil, rota, isolamento, política WebRTC, consultas NVD e contadores. Nenhum modo garante anonimato, apagamento forense ou equivalência a Tails/Tor Browser.

Use Tor Browser oficial quando precisar das suas garantias específicas. A proteção contra fingerprinting do AveBrowser é limitada à redução de APIs (JavaScript/WebGL no perfil Amnésico), não inclui as modificações do Tor Browser. A aplicação não instala firewall nem testa vazamentos de DNS externos.

## Privacy Center

O perfil inicial é **Padrão** a cada abertura, exceto com a opção `--amnesic`. Para mudar, clique no perfil no topo, escolha outro e confirme. Salve trabalhos antes de trocar. A troca encerra a sessão, inclusive o Workspace, favoritos e regras adicionais. Renovar a sessão mantém o perfil escolhido até sair.

| Controle | Padrão | Privado | Restrito |
|---|---|---|---|
| Câmera e microfone | Por site | Por site | Bloqueados |
| Localização | Por site | Bloqueada | Bloqueada |
| Histórico da sessão | Ligado inicialmente | Desligado inicialmente | Desativado |
| Busca na barra, reputação e links do Workspace | Disponíveis | Confirmação | Desativados |
| DEV | Só sem Tor | Desativado | Desativado |
| Downloads | Aviso na janela de destino | Confirmação adicional | Confirmação adicional |

Os quatro perfis mantêm a filtragem de cookies HTTP entre hosts. O perfil Restrito mantém a limpeza de parâmetros publicitários ligada. A navegação normal continua conectada à internet. As restrições de serviços se aplicam aos comandos do aplicativo, não ao conteúdo carregado por sites. Nenhum perfil garante anonimato.

Em **Domínios bloqueados nesta sessão**, cole até 300 domínios ASCII separados por espaços ou linhas e clique em **Aplicar lista**. A lista complementa as regras internas para novas requisições. Aplique o campo vazio para remover os extras. Não há atualização remota. Os totais do relatório incluem bloqueios anteriores da mesma sessão.


Clique no **perfil ativo** no topo ou em **Privacidade** na nova aba.

- **Relatório de bloqueios** — Veja as requisições agrupadas pela regra local que as bloqueou. O relatório guarda contagens na memória, sem URLs completas ou parâmetros. Uma regra pode cobrir vários subdomínios e a contagem inclui repetições. A nova sessão zera o relatório e descarta as regras adicionais.
- **Permissões deste site** — Em uma origem HTTPS, ative ou desative a opção de perguntar. Revise as exceções em **Sites em modo Perguntar**. Use **Bloquear** para revogar pedidos futuros. Para encerrar um acesso já concedido, feche a aba.
- **Preferências e limpeza automática** — Desative a lista do histórico para esvaziá-la e parar de registrar novas visitas. As pilhas de navegação de cada aba e os favoritos continuam disponíveis. Nos perfis Padrão e Privado, é possível desligar a remoção de parâmetros publicitários sem desativar a prioridade HTTPS. No Restrito, a lista de histórico permanece desativada e a limpeza de parâmetros permanece ligada.
- **Inatividade** — O temporizador inicia desligado. Escolha 5, 15, 30 ou 60 minutos. O Lite consulta o tempo de inatividade do computador informado pelo sistema operacional. Usar outros programas também pode adiar a limpeza. Nos 30 segundos finais aparece um aviso na barra. Para adiar, mova o mouse ou use o teclado. O comportamento depende de o sistema informar a inatividade corretamente.

> [!WARNING]
> Ao atingir o limite, o aplicativo inicia uma sessão vazia sem outro pedido de confirmação. Fecha todas as abas, inclusive durante leitura ou reprodução de vídeo. Salve trabalhos antes de ativar. As preferências de histórico, links e tempo continuam na nova sessão e retornam ao padrão quando o aplicativo é reiniciado. Downloads e cópias na área de transferência podem permanecer.

### Proton VPN e Mullvad

Use o aplicativo oficial do [Proton VPN](https://protonvpn.com/download) ou do [Mullvad](https://mullvad.net/download/). Conecte-o antes de navegar e verifique no próprio cliente se o AveBrowser Lite está incluído nas regras de roteamento. Após trocar de rede, confirme o estado da VPN novamente.

O indicador **Rede do sistema** mostra a configuração solicitada pelo navegador. A central não consulta serviços externos de IP, não verifica o túnel, não ativa uma VPN e não impede tráfego se a VPN cair. O modo opcional de proxy local também não confirma o circuito. A compatibilidade com esses clientes não foi testada em conexão real.

## Nova sessão sem fechar o navegador

1. Clique no **perfil ativo** no topo da janela ou em **Privacidade** na nova aba.
2. Confira quantas requisições foram bloqueadas, quantos pedidos de permissão foram negados e quantos itens há no histórico e nos favoritos. Os contadores são locais e incluem repetições.
3. Escolha **Nova sessão** e confirme em **Fechar abas e limpar**. Para manter as abas abertas, clique em **Cancelar** ou pressione Esc.

O Lite fecha todas as abas e cria uma sessão independente em memória. Cookies, armazenamento dos sites, histórico, favoritos e contadores anteriores deixam de estar disponíveis na nova sessão. Salve seu trabalho antes de confirmar. Downloads salvos permanecem no disco. A troca de sessão não muda seu IP nem garante anonimato.

## Como funciona o Privacy Shield

- **Cookies HTTP** — O Lite remove cabeçalhos Cookie e Set-Cookie de subrecursos de outros hosts, inclusive subdomínios. O contador mede cabeçalhos, não cookies individuais. Navegações principais ficam de fora. O filtro não cobre todas as formas de armazenamento por scripts e pode interferir em logins incorporados.
- **Links e HTTPS** — Na navegação principal por GET, o Lite troca HTTP por HTTPS, exceto em localhost e endereços de loopback. Sites apenas HTTP podem falhar. O Lite remove parâmetros de campanha conhecidos, como utm_source, fbclid e gclid. Preserva parâmetros em links com marcadores conhecidos de assinatura ou autenticação. Formatos personalizados ainda podem falhar. O contador inclui upgrades HTTPS e limpezas.
- **Permissões** — Abra uma página HTTPS e selecione **Perfil ativo → Permissões deste site**. No Padrão, a opção Perguntar abrange câmera, microfone e localização. No Privado, abrange apenas câmera e microfone. No Restrito, essas permissões ficam bloqueadas. O modo Perguntar não concede acesso automaticamente. Ele se aplica à origem da página principal, incluindo a porta, durante a sessão. O sistema operacional também pode impedir o acesso. Feche a aba para encerrar acessos em uso.
- **Rastreadores** — A lista local inclui mais domínios de publicidade e análise. O Lite não envia o histórico a um serviço de análise. A filtragem é parcial e não oculta seu IP.

## AveWorkspace

Clique no botão ◈ ao lado da estrela ou pressione **Ctrl+Shift+K**. Ele também mostra o estado do domínio quando um projeto tem listas de escopo. A janela separada mantém a página acessível. Escolha **Projetos e arquivos** para criar, exportar ou importar um projeto. Use o seletor lateral para mudar de projeto.

| Ferramenta | Como usar |
|---|---|
| AveNotes | Registre notas com horário e origem da aba, sem o caminho ou parâmetros. |
| AveCapture | Capture a área visível ou a página inteira, depois arraste para recortar, ocultar, circular, inserir uma seta ou comentar. Salve a cópia em PNG com cálculo de SHA-256. A captura inteira redimensiona a página temporariamente e pode falhar acima de 12 mil pixels de altura ou em páginas dinâmicas. |
| AveReport | Preencha título, descrição, impacto, evidências, recomendações e referências. Exporte em PDF ou Markdown. |
| AveSearch | Busque notícias ou documentos públicos no Google, com filtros de PDF e data. |
| AveJSON | Formate e compare dois documentos locais por linha, com chaves ordenadas. Use cópias porque a conversão pode arredondar números grandes ou descartar chaves duplicadas. |
| AveHash | Calcule SHA-256 de um arquivo de até 128 MB e compare com uma referência. |
| AveTimeline | Consulte notas, capturas e exportações ou registre eventos manualmente. |
| AveTranslate | Cole o trecho e escolha um idioma de destino no Google Tradutor. |
| AveMetadata | Confira tipo, tamanho, dimensões e data de modificação de JPEG, PNG ou WebP. Recrie um PNG a partir dos pixels, sem copiar EXIF. A imagem pode perder animação e informações de cor. |
| AveLibrary | Guarde referências HTTP ou HTTPS sem credenciais, parâmetros ou fragmentos. |
| AveMind | Organize até 150 ideias em uma árvore por projeto. |
| AveScope | Registre o programa e as regras. Liste domínios exatos, um por linha. Exclusões prevalecem. O indicador é informativo, não concede autorização e não bloqueia a navegação. |

**Privacidade** — Busca e tradução abrem uma aba com acesso ao Google e enviam os termos digitados. Abrir referências também acessa sites externos. No perfil Padrão, esses comandos são permitidos; no Privado, exigem confirmação adicional; no Restrito, a abertura de links externos pelo Workspace fica indisponível. Os outros recursos trabalham localmente. Confira a origem das páginas antes de registrar notas e revise as capturas antes de compartilhar.

**Salvamento** — Fechar o painel apenas o oculta. Renovar a sessão, atingir o limite de inatividade ou sair descarta os projetos em memória. Antes disso, exporte o projeto ativo em .ave com uma senha de pelo menos 12 caracteres. O arquivo usa AES-256-GCM e PBKDF2-SHA-256 com 600 mil iterações. Não há recuperação de senha. O limite do projeto é 8 MB. Salve separadamente as imagens. Arquivos usados para cálculo de hash, consultas, textos de tradução e comparações JSON não fazem parte do arquivo. PDF, Markdown e PNG permanecem no disco sem criptografia do aplicativo.

## Extensões locais e modo desenvolvedor

1. Use o perfil **Padrão**, com a rede do sistema. Clique em **Extensões** entre Workspace e Favoritos. Ative **Modo desenvolvedor**.
2. Extraia o ZIP se necessário. Clique em **Carregar sem compactação** e escolha a pasta que contém o arquivo `manifest.json`. Em projetos compilados, normalmente é a pasta de saída.
3. Confira a origem do código, as permissões e os sites declarados antes de confirmar. O botão **Abrir popup** aparece quando há um popup declarado. A página de opções também pode ser aberta quando declarada.
4. Digite uma URL HTTP ou HTTPS completa em **Página de teste** e clique em **Abrir janela DEV**. O menu Desenvolvimento oferece as ferramentas do desenvolvedor. Depois de editar a extensão, use **Recarregar**, confirme e abra uma nova janela DEV. **Remover** descarrega a extensão sem excluir a pasta. Ambos fecham todas as janelas DEV.

**Privacidade** — O perfil DEV usa disco e rede do sistema. As extensões ficam fora das abas privadas e podem acessar informações das páginas de teste ou fazer conexões externas. Não use contas sensíveis. Fechar o painel mantém o modo ativo. Ao desativar, renovar a sessão ou sair, o aplicativo descarrega as extensões e tenta limpar os dados do perfil. Arquivos residuais podem permanecer. Carregue novamente a pasta na próxima sessão. O modo DEV fica indisponível nos perfis Privado e Restrito e com `--tor`. A lista de extensões mostra permissões declaradas, inclusive opcionais; isso não comprova o comportamento da extensão.

**Compatibilidade** — O [Electron oferece suporte parcial às APIs do Chrome](https://www.electronjs.org/docs/latest/api/extensions). Não há instalação direta via Chrome Web Store ou CRX. O popup abre como janela independente, sem garantia de equivalência à aba ativa do Chrome. Downloads, novas janelas e solicitações de permissões de sites são bloqueados no perfil DEV. As proteções específicas das abas privadas não se aplicam a esse perfil.

## Botão direito

O menu nativo acompanha o tema do sistema. A pesquisa pela barra usa DuckDuckGo quando permitida pelo perfil.

- Em páginas, use Voltar, Avançar, Recarregar, Imprimir (Ctrl+P), Ver código-fonte da página (Ctrl+U) ou Inspecionar. O código-fonte abre em outra janela e pode repetir a solicitação. Inspecionar abre o DevTools da página. Evite colar comandos desconhecidos no console.
- Em links HTTP ou HTTPS, copie o endereço ou abra uma nova aba. Em imagens carregadas, copie a imagem e, se o endereço for HTTP ou HTTPS, copie o endereço ou salve o arquivo.
- Em campos editáveis e na barra, use Desfazer, Refazer, Recortar, Copiar, Colar e Selecionar tudo. A disponibilidade depende da seleção e do campo.

> [!IMPORTANT]
> **Os downloads ficam no dispositivo.** A limpeza local também não apaga registros de sites, provedores de internet ou contas conectadas.

## Atalhos

**Ctrl+Shift+K** abre o AveWorkspace.

| Teclas | Ação |
| --- | --- |
| <kbd>Ctrl</kbd> + <kbd>L</kbd> | Selecionar o endereço |
| <kbd>Enter</kbd> | Abrir o endereço ou pesquisar |
| <kbd>Esc</kbd> | Restaurar o endereço da página enquanto edita a barra |
| <kbd>Ctrl</kbd> + <kbd>T</kbd> | Abrir uma aba |
| <kbd>Ctrl</kbd> + <kbd>W</kbd> | Fechar a aba atual. Na última aba, encerra a sessão |
| <kbd>Ctrl</kbd> + <kbd>R</kbd> | Recarregar a página |
| <kbd>Ctrl</kbd> + <kbd>D</kbd> | Adicionar ou remover um favorito temporário |
| <kbd>Ctrl</kbd> + <kbd>H</kbd> | Consultar a lista do histórico da sessão, quando disponível |

## Privacidade

| O que está em jogo | Como o Lite trata os dados |
| --- | --- |
| Histórico, favoritos e cookies | Ficam na sessão em memória; o aplicativo tenta descartar os dados ao sair ou renovar a sessão |
| Cache e senhas | Cache HTTP persistente desativado. O app não oferece cofre de senhas |
| Anúncios e rastreadores | Uma [lista local](policy.js) bloqueia alguns domínios. O contador soma requisições, inclusive repetidas |
| Câmera, microfone e localização | Bloqueados por padrão. O painel permite ativar perguntas por origem HTTPS, conforme o perfil |
| Arquivos e registros | Downloads, dados de versões anteriores, registros do sistema e relatórios de falha podem permanecer |
| Identidade online | Sites podem reconhecer o usuário por login, endereço IP ou características do navegador |

### Rede do sistema, VPN e Tor

Por padrão, o Lite segue as configurações de rede do sistema. Se você usa uma VPN externa, a cobertura depende das regras dela. Verifique a conexão no aplicativo da VPN. O Lite não instala nem controla uma VPN.

O modo opcional `npm run tor` ou `--tor` inicia com proxy SOCKS5 local obrigatório em `127.0.0.1:9050`; também pode alterar a rota pelo Privacy Center. É necessário um serviço externo em execução. O botão Verificar rota verifica a resolução da sessão e consulta o serviço Tor mediante ação explícita. Não há garantia de anonimato ou cobertura de todo o sistema; use o Tor Browser oficial para as proteções próprias desse navegador.

> [!NOTE]
> O Lite não garante anonimato nem apagamento forense. Para as proteções específicas do Tor Browser, consulte o [projeto oficial](https://www.torproject.org/download/).

## Ajuda

| Problema | O que verificar |
|---|---|
| Não encontro o instalador | Abra a [execução bem-sucedida](https://github.com/Charyflux/ave/actions/workflows/windows.yml), entre no GitHub e procure **Artifacts**. Se expirou, escolha a última execução bem-sucedida da branch main |
| O Windows alerta sobre o aplicativo | O executável não possui assinatura digital. Confirme a origem, verifique a integridade e mantenha as proteções do sistema |
| O aplicativo não inicia pelo código-fonte | Verifique Node.js 24, npm, conexão para instalação das dependências e a presença de `package.json` na pasta atual |
| O Linux informa uma biblioteca ausente | Consulte os pacotes e orientações da sua distribuição para Electron. Use uma sessão gráfica e preserve o sandbox |
| A barra não abre uma página | Pressione Ctrl+L e tente um endereço HTTPS completo. Confira a rede, o perfil e as regras adicionais de bloqueio |
| Uma pesquisa ou recurso externo fica indisponível | No perfil Restrito, pesquisas pela barra e abertura de links pelo Workspace são bloqueadas pelo aplicativo |
| Meus favoritos ou projetos sumiram | São temporários. Renovar a sessão, trocar de perfil, atingir a inatividade configurada ou sair descarta os dados em memória. Exporte projetos antes dessas ações |
| Uma extensão não carrega | Verifique se está no Padrão sem Tor e se escolheu a pasta correta com `manifest.json`. O suporte a APIs do Chrome é parcial |
| Minha conexão Tor ou VPN aparece não verificada | O indicador mostra a configuração solicitada. O app não confirma a rota nem o circuito. Para anonimato, consulte o Tor Browser oficial |

## Desenvolvimento e testes

| Arquivo | Responsabilidade |
|---|---|
| [main.js](main.js) | Janelas, abas, controle dos perfis, permissões e ciclo da sessão |
| [policy.js](policy.js) | Interpretação de endereços, regras de bloqueio, políticas de perfis e limpeza de links |
| [safety.js](safety.js) | Sinais de risco da página |
| [bridge.js](bridge.js) | Comunicação controlada da interface com o processo principal |
| [ui.html](ui.html), [ui.css](ui.css), [ui.js](ui.js) | Interface do navegador |
| [extensions.js](extensions.js) | Perfil separado e gerenciamento de extensões locais |
| [workspace.js](workspace.js), [workspace.main.js](workspace.main.js), [workspace.core.js](workspace.core.js) | AveWorkspace e ferramentas de projetos |
| [package.json](package.json) | Dependências, versão e comandos |
| [windows.yml](.github/workflows/windows.yml) | Pipeline de testes e empacotamento do Windows |

```bash
npm ci
npm test
```

Na atualização dos perfis, os 29 testes automatizados foram aprovados e a sintaxe do JavaScript foi verificada. O pipeline do Windows concluiu os testes e gerou o artefato. Os testes cobrem regras de endereços, filtragem, sinais locais de phishing, perfis, escopo e extensões. Ainda faltam testes manuais de instalação e interface da atualização, compatibilidade entre sistemas, comportamento de rede e garantias de limpeza.

Para [relatar um problema](https://github.com/Charyflux/ave/issues), informe o sistema, a versão do navegador, o perfil selecionado, os passos para reproduzir, o resultado observado e o resultado esperado. Remova informações pessoais, cookies, tokens e URLs privadas das capturas.

[↑ Voltar ao início](#avebrowser-lite)

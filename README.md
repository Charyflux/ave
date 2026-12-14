# AveBrowser Lite 2.0.0

Navegador experimental em Electron para sessões temporárias. Esta edição substitui o aplicativo anterior e usa um perfil separado. Os dados de instalações antigas não são apagados.

## Windows x64

Em [Actions](https://github.com/Charyflux/ave/actions/workflows/windows.yml), abra uma execução concluída com sucesso e baixe o artefato AveBrowser-Lite-Windows-x64. Extraia o ZIP. O instalador é experimental e não possui assinatura digital. Para compilar localmente com Node.js 24, execute `npm ci`, `npm test` e `npm run build:win`. O instalador fica em `dist/`.

## Usar a partir do código

Com Node.js 24, execute `npm ci` e `npm start`. Digite o endereço e pressione Enter ou clique na seta. Domínios usam HTTPS por padrão. Pesquisas são enviadas ao Google.

| Atalho | Ação |
| --- | --- |
| Ctrl ou Cmd + L | Selecionar endereço |
| Ctrl ou Cmd + T / W | Abrir / fechar aba |
| Ctrl ou Cmd + R | Recarregar |
| Ctrl ou Cmd + D | Alternar favorito temporário |
| Ctrl ou Cmd + H | Últimas 100 páginas da sessão |

## Privacidade e limites

As abas compartilham uma sessão em memória sem cache HTTP persistente. O app não oferece cofre de senhas. Fechar a última aba, fechar a janela ou escolher **Limpar e sair** encerra o processo e descarta histórico, favoritos e dados da sessão. Fechar uma única aba mantém a sessão das demais. Downloads, registros do sistema operacional, arquivos de falhas e registros de terceiros podem permanecer. Não há apagamento forense.

A lista local em policy.js bloqueia alguns domínios de publicidade e rastreamento. A cobertura é parcial e pode afetar sites. Permissões como câmera, microfone e localização são negadas. Não há atualizações automáticas. Mantenha o Electron atualizado.

Por padrão o navegador segue a rede do sistema, inclusive uma VPN externa conforme as regras dela. Não instala, gerencia nem verifica uma VPN. Para solicitar um proxy Tor local já em execução, use `npm run tor` ou inicie o executável com `--tor`. O proxy configurado é SOCKS5 em 127.0.0.1 na porta 9050. A indicação no topo mostra a configuração solicitada e não confirma o circuito. O Lite não inclui o Tor Browser e não garante anonimato, proteção contra identificação do navegador ou cobertura de todo tráfego do sistema. Para necessidades de anonimato, prefira o [Tor Browser oficial](https://www.torproject.org/download/).

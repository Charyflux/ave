# AveVPN · piloto privado

Estado atual — integração local experimental. Ainda não há servidor disponibilizado pelo projeto. Estes modelos são para um administrador preparar um piloto com um dispositivo e um servidor próprio. Não oferecem anonimato garantido. O WireGuard é um componente externo e independente do Electron.

## Antes de conectar

1. Escolha um servidor Linux sob seu controle com endereço público, suporte a WireGuard e autorização do provedor para VPN. Confira custos de tráfego e retenção de metadados. O piloto usa UDP 51820 e a faixa interna 10.77.34.0/24. Verifique conflitos com a sua rede.
2. Use o [cliente oficial](https://www.wireguard.com/install/) e crie uma chave por dispositivo no próprio sistema. Só as chaves públicas devem ser trocadas. Nunca envie arquivos preenchidos, chaves privadas ou códigos QR para o GitHub ou chat.
3. No servidor, use o modelo de servidor com a chave privada local e a chave pública do cliente. Salve a configuração real fora do repositório, com leitura restrita ao administrador. No cliente, use o nome exato AveVPN e preencha localmente a chave privada do dispositivo, a chave pública do servidor, o endereço e um resolvedor DNS IPv4 de confiança.
4. O administrador ainda precisa configurar o encaminhamento IPv4, o retorno do tráfego por rota ou NAT, o firewall e o acesso UDP de acordo com o provedor. Restrinja o acesso às redes de administração. Os modelos sozinhos não habilitam saída para a internet.
5. O perfil solicita a rota padrão IPv4 e encaminha a rota padrão IPv6 ao túnel. Este piloto não oferece saída IPv6. Conexões IPv6 podem falhar. Valide o comportamento no sistema de destino antes de usar.

## Critérios de aceitação

- Verificar a negociação recente e o tráfego em ambos os sentidos no aplicativo WireGuard. Confirmar a saída IPv4 e o caminho do DNS usando um destino de teste sob controle do operador.
- Confirmar o comportamento IPv6, a reconexão após suspensão e a queda do servidor. O navegador não bloqueia a navegação ao perder o túnel.
- Revogar o dispositivo removendo sua chave pública do servidor e confirmar que uma nova negociação não é aceita.
- Testar o indicador com o perfil ativo, inativo e sem servidor. Ele observa um nome de interface, não o estado do servidor. Uma interface homônima pode gerar falso positivo.

## Dados e transparência

O painel consulta as interfaces locais a cada cinco segundos e transmite à interface gráfica apenas o estado da detecção. Essa verificação não consulta um serviço de IP externo nem registra endereços em arquivo.

O servidor precisa manter chaves públicas e endereços internos dos dispositivos autorizados. Durante a operação, o WireGuard processa dados como endereço de origem, horário da negociação e contadores de tráfego. O provedor, o sistema e o resolvedor DNS podem manter registros próprios.

Antes de oferecer o serviço a terceiros, documente as finalidades, os prazos de retenção e o acesso a registros, backups e métricas. Valide as configurações com revisão independente antes de fazer qualquer declaração sobre ausência de registros. Nenhuma auditoria foi concluída.

# Inventário e análise de tráfego

O Console SOC inicia inventários Nmap por ativo e analisa arquivos de captura enviados pelo operador. A triagem associa evidências a avisos oficiais e registra o grau de confirmação de cada achado.

## Inventário Nmap

- [ ] Em `security_tools_routes.py` e `security_tools_service.py`, adicionar um endpoint que recebe o identificador do ativo e uma lista limitada de portas TCP.
- [ ] Reutilizar a autorização operacional, a validação de escopo e a auditoria. Resolver o destino no backend e passar somente o endereço validado ao executável com argumentos fixos.
- [ ] Converter o XML em endereços, portas, estados, serviços e versões. Exibir os resultados e erros operacionais no painel de ferramentas.
- [ ] Verificar autorização vencida, acesso de outra organização, escopo bloqueado, timeout e normalização da saída.

## Capturas TShark

- [ ] Adicionar upload autenticado de PCAP e PCAPNG no painel. Processar arquivos localmente com limites de tamanho, tempo e número de pacotes.
- [ ] Retornar contagens por protocolo e pares de comunicação, preservando apenas metadados necessários para a análise.
- [ ] Verificar captura inválida, arquivo acima do limite e indisponibilidade do executável.

## Triagem

- [ ] Apresentar avisos de fornecedores com produto, versão afetada, fonte, evidência, impacto e correção. Tratar a associação por versão detectada como indício.
- [ ] Verificar distinção entre produtos homônimos, versões afetadas e corrigidas e respostas indisponíveis da fonte.

## Ataques controlados e detecção

- [x] Oferecer laboratório restrito a ativos `LAB` com autorização `VERIFIED`, bloqueado em produção e limitado a 256 portas TCP.
- [x] Executar somente scripts NSE de reconhecimento e detecção (sem perfis de DoS, força bruta ou exploração destrutiva), com argumentos fixos e `unsafe=0`.
- [x] Permitir captura TShark ao vivo durante o ataque controlado, com filtro BPF restrito ao endereço validado e duração máxima de 30 segundos.
- [x] Detectar indícios de port scan, SYN flood, força bruta, scanners HTTP, payloads web, DNS tunneling, ARP spoofing, ICMP flood, Basic Auth e protocolos em texto claro.
- [x] Correlacionar portas/serviços expostos e saídas de scripts NSE em achados com severidade, MITRE ATT&CK, CWE e correção.

## Estado da implementação

O painel **Segurança & Ferramentas SOC** oferece **Nmap e TShark**. O inventário resolve e verifica o endereço no servidor, usa até 32 portas TCP e apresenta os identificadores de produto retornados pelo Nmap. A análise de captura aceita PCAP ou PCAPNG de até 8 MiB e resume até 10.000 pacotes, agora com indicadores de ataque.

O modo **Laboratório de ataques** aceita apenas ativos `LAB` verificados e é bloqueado em produção. Ele executa perfis `RECON` e `VULN` com uma lista fixa de scripts NSE não destrutivos, pode capturar o tráfego com TShark por até 30 segundos e apresenta os achados de exposição e de vulnerabilidade. A captura ao vivo depende de permissão de rede do processo do backend; a imagem Docker concede `cap_net_raw` ao `dumpcap` e, quando a captura não está disponível, a execução do Nmap continua e o painel informa o motivo.

A consulta à NVD é iniciada pelo operador quando há um identificador CPE de aplicação com versão específica. Ela envia apenas o CPE à NVD, limita a apresentação às primeiras 20 ocorrências e indica quando o registro público cita o Metasploit. Cada registro abre a ficha da NVD para consulta aos avisos e correções do fornecedor.

A imagem de backend inclui os dois executáveis. Uma instalação direta requer ambos no PATH do processo do backend. A verificação local cobriu os testes automatizados, a compilação TypeScript e a resposta da NVD. A execução com os binários reais e a construção da imagem ainda precisam de um ambiente com os executáveis ou com o Docker ativo.

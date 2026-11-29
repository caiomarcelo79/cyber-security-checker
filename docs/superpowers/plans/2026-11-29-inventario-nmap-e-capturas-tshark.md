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

## Estado da implementação

O painel **Segurança & Ferramentas SOC** oferece **Nmap e TShark**. O inventário resolve e verifica o endereço no servidor, usa até 32 portas TCP e apresenta os identificadores de produto retornados pelo Nmap. A análise de captura aceita PCAP ou PCAPNG de até 8 MiB e resume até 10.000 pacotes.

A consulta à NVD é iniciada pelo operador quando há um identificador CPE de aplicação com versão específica. Ela envia apenas o CPE à NVD, limita a apresentação às primeiras 20 ocorrências e indica quando o registro público cita o Metasploit. Cada registro abre a ficha da NVD para consulta aos avisos e correções do fornecedor.

A imagem de backend inclui os dois executáveis. Uma instalação direta requer ambos no PATH do processo do backend. A verificação local cobriu os testes automatizados, a compilação TypeScript e a resposta da NVD. A execução com os binários reais e a construção da imagem ainda precisam de um ambiente com os executáveis ou com o Docker ativo.

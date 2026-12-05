# Central de ferramentas: Defesas e Ataques

O painel **Segurança & Ferramentas SOC** foi organizado em duas categorias:

- **Defesas**: Firewall Tester, Malware Analysis, Forensics, Password Tools, WiFi Auditor e DDoS Analyzer.
- **Ataques**: Nmap e TShark, OSINT & Recon, Web Payload Lab, Credential Lab, Wireless Lab e Pentest Assistant.

## Catálogo inspirado em distros

Cada categoria apresenta um catálogo de referência com famílias de ferramentas encontradas em Kali Linux, Parrot OS, BlackArch e BackBox. O catálogo é informativo; somente os workspaces implementados no console executam ações.

## Novas ferramentas implementadas

### OSINT & Recon

Reconhecimento passivo de DNS (A, AAAA, MX, NS, TXT, CNAME, SOA, SPF e DMARC), fingerprint HTTP, RDAP e Certificate Transparency. Gera achados de cabeçalhos ausentes, TLS inválido, banners expostos e políticas de e-mail. Nenhum payload é enviado.

### Web Payload Lab

Catálogo de payloads de teste para XSS, SQLi, LFI, Command Injection, SSRF, XXE, SSTI, Log4Shell e Open Redirect. Aplica codificações URL, dupla URL, entidade HTML, Base64, Hex e Unicode, e monta um comando cURL opcional. O backend não envia as requisições.

### Credential Lab

- Identificação de formatos de hash (bcrypt, Argon2, SHA-crypt, Kerberoast, NetNTLMv2, MD5/NTLM, SHA-1/256/512).
- Geração determinística e limitada de wordlists a partir de palavras-base.
- Construção de comandos Hydra/Medusa com validação de host, wordlist, usuário e limite de 4 threads.

Nenhum hash é quebrado e nenhum comando é executado.

### Wireless Lab

Gera passos e comandos Aircrack-ng para monitor mode, captura de handshake, deauth controlado, validação e teste offline de wordlist. BSSID, canal, interface e caminhos são validados. O backend não executa os comandos.

### DoS Resilience Lab

Stress test HTTP estritamente limitado para medir resiliência em ativo `LAB`:

- Somente `GET`/`HEAD`.
- Duração máxima de 10 segundos.
- Concorrência máxima de 5.
- Taxa máxima de 20 requisições por segundo.
- Parada automática quando mais de 50% das requisições falham após 20 amostras.
- Sem SYN flood, UDP flood, spoofing, amplificação ou slowloris.

O resultado mostra requisições totais, sucessos, falhas, códigos HTTP, latência média, P95, RPS real e taxa de erro. O endpoint é bloqueado em produção e exige ativo `LAB` com autorização.

## Guardrails

- Todas as rotas exigem sessão de usuário e papel mínimo `SECURITY_ANALYST`.
- O modo restrito usa ativo autorizado ou host de laboratório; o modo `UNRESTRICTED_TARGETS` mantém a validação de sintaxe e registra auditoria.
- Ferramentas ofensivas geram apenas payloads, planos e comandos; não executam ações destrutivas, DoS, força bruta real ou exploração.
- As ações são registradas na trilha de auditoria (`OSINT_RECON_REQUESTED`, `WEB_PAYLOAD_LAB_REQUESTED`, `CREDENTIAL_*`, `WIRELESS_PLAN_REQUESTED`).

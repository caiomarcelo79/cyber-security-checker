import React from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";

import { SecurityToolsPanel } from "@/components/security-tools-panel";

afterEach(() => {
  vi.unstubAllGlobals();
});

it("renderiza o hub Segurança & Ferramentas SOC", () => {
  render(<SecurityToolsPanel token={null} assets={[]} />);

  expect(screen.getByText("Defesas")).toBeInTheDocument();
  expect(screen.getByText("Ataques")).toBeInTheDocument();
  expect(screen.getByText("Pentest Assistant")).toBeInTheDocument();
  expect(screen.getByText("PRO")).toBeInTheDocument();
  expect(screen.getByText("Password Tools")).toBeInTheDocument();
  expect(screen.getByText("Forensics")).toBeInTheDocument();
  expect(screen.getByText("Firewall Tester")).toBeInTheDocument();
  expect(screen.getByText("Malware Analysis")).toBeInTheDocument();
  expect(screen.getByText("WiFi Auditor")).toBeInTheDocument();
  expect(screen.getByText("DDoS Analyzer")).toBeInTheDocument();
  expect(screen.getByText("Nmap e TShark")).toBeInTheDocument();
  expect(screen.getByText("OSINT & Recon")).toBeInTheDocument();
  expect(screen.getByText("Web Payload Lab")).toBeInTheDocument();
  expect(screen.getByText("Credential Lab")).toBeInTheDocument();
  expect(screen.getByText("Wireless Lab")).toBeInTheDocument();
  expect(screen.getByText("DoS Resilience Lab")).toBeInTheDocument();
  expect(screen.getByText(/Catálogo inspirado em distros de hacking/)).toBeInTheDocument();
  expect(screen.getByText("Kali Linux")).toBeInTheDocument();
  expect(screen.getAllByText("BlackArch").length).toBeGreaterThan(0);
});

it("envia uma captura ao TShark e exibe o resumo", async () => {
  const fetchMock = vi.fn(async () => Response.json({
    packets: 1,
    packet_limit_reached: false,
    protocols: { tcp: 1 },
    conversations: [{ source: "192.0.2.1", destination: "192.0.2.2", packets: 1 }],
  }));
  vi.stubGlobal("fetch", fetchMock);
  render(<SecurityToolsPanel token="test-token" assets={[]} />);
  fireEvent.click(screen.getByRole("button", { name: /Nmap e TShark/i }));
  const capture = new File([new Uint8Array([10, 13, 13, 10])], "capture.pcapng");
  fireEvent.change(screen.getByLabelText(/Captura PCAP/), { target: { files: [capture] } });
  fireEvent.click(screen.getByRole("button", { name: "Analisar com TShark" }));

  expect(await screen.findByText("192.0.2.2")).toBeInTheDocument();
  expect(fetchMock).toHaveBeenCalledWith(
    expect.stringContaining("/security-tools/network/capture"),
    expect.objectContaining({ method: "POST", body: capture }),
  );
});

it("inicia o inventário pelo link e usa a porta informada nele", async () => {
  const fetchMock = vi.fn(async () => Response.json({ address: "192.0.2.1", ports: [] }));
  vi.stubGlobal("fetch", fetchMock);
  render(<SecurityToolsPanel token="test-token" assets={[]} />);
  fireEvent.click(screen.getByRole("button", { name: /Nmap e TShark/i }));
  fireEvent.change(screen.getByLabelText("Link do destino"), {
    target: { value: "https://lab.example:8443/" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Rodar Nmap" }));
  expect(await screen.findByText("Endereço verificado 192.0.2.1")).toBeInTheDocument();
  expect(fetchMock).toHaveBeenCalledWith(
    expect.stringContaining("/security-tools/network/inventory"),
    expect.objectContaining({
      body: JSON.stringify({ target_url: "https://lab.example:8443/", ports: [8443] }),
    })
  );
});

it("exibe indícios de ataque detectados na captura TShark", async () => {
  const fetchMock = vi.fn(async () =>
    Response.json({
      packets: 42,
      packet_limit_reached: false,
      protocols: { tcp: 42 },
      conversations: [],
      attack_indicators: [
        {
          finding_id: "TSHARK-PORTSCAN-1",
          severity: "HIGH",
          category: "RECONHECIMENTO",
          title: "Possível varredura de portas",
          description: "Muitas portas distintas foram acessadas.",
          evidence: "distinct_ports=40",
          mitre_attack: "T1046",
          cwe_id: "CWE-200",
          remediation: "Bloqueie a origem.",
          confidence: "HIGH",
        },
      ],
      attack_summary: {
        total: 1,
        by_severity: { CRITICAL: 0, HIGH: 1, MEDIUM: 0, LOW: 0, INFO: 0 },
        risk_level: "HIGH",
      },
    })
  );
  vi.stubGlobal("fetch", fetchMock);
  render(<SecurityToolsPanel token="test-token" assets={[]} />);
  fireEvent.click(screen.getByRole("button", { name: /Nmap e TShark/i }));
  const capture = new File([new Uint8Array([10, 13, 13, 10])], "capture.pcapng");
  fireEvent.change(screen.getByLabelText(/Captura PCAP/), { target: { files: [capture] } });
  fireEvent.click(screen.getByRole("button", { name: "Analisar com TShark" }));

  expect(await screen.findByText("Possível varredura de portas")).toBeInTheDocument();
  expect(screen.getByText("Ataques detectados na captura")).toBeInTheDocument();
});

it("executa ataque controlado em ativo LAB e mostra achados NSE", async () => {
  const fetchMock = vi.fn(async () =>
    Response.json({
      address: "192.0.2.10",
      profile: "VULN",
      ports: [
        {
          port: 445,
          state: "open",
          service: "microsoft-ds",
          product: "Microsoft Windows",
          version: null,
          cpes: [],
        },
      ],
      scripts: [
        {
          id: "smb-vuln-ms17-010",
          output: "VULNERABLE: MS17-010",
          port: 445,
        },
      ],
      findings: [
        {
          finding_id: "NMAP-SCRIPT-smb-vuln-ms17-010-445",
          severity: "CRITICAL",
          category: "NSE",
          title: "EternalBlue (MS17-010)",
          description: "O script retornou evidência compatível.",
          evidence: "VULNERABLE: MS17-010",
          mitre_attack: "T1210",
          cwe_id: "CWE-787",
          remediation: "Aplique o patch MS17-010.",
          confidence: "HIGH",
        },
      ],
      summary: {
        total: 1,
        by_severity: { CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
        risk_level: "CRITICAL",
      },
      capture: {
        available: false,
        detail: "Captura ao vivo desativada.",
        summary: null,
      },
    })
  );
  vi.stubGlobal("fetch", fetchMock);
  const labAsset = {
    id: "asset-lab-1",
    organization_id: "org-1",
    name: "Alvo de laboratório",
    target_url: "http://lab-target",
    hostname: "lab-target",
    asset_type: "DOMAIN" as const,
    environment: "LAB" as const,
    owner_name: "Equipe",
    owner_email: "ops@lab.local",
    tags: [],
    excluded_paths: [],
    risk_score: 0,
    authorization_status: "VERIFIED" as const,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
  };
  render(<SecurityToolsPanel token="test-token" assets={[labAsset]} />);
  fireEvent.click(screen.getByRole("button", { name: /Nmap e TShark/i }));
  fireEvent.click(screen.getByRole("button", { name: "Laboratório de ataques" }));
  fireEvent.change(screen.getByLabelText("Ativo de laboratório"), {
    target: { value: "asset-lab-1" },
  });
  fireEvent.change(screen.getByLabelText("Perfil de ataque"), {
    target: { value: "VULN" },
  });
  fireEvent.click(screen.getByRole("button", { name: /Executar ataque controlado/i }));

  expect(await screen.findByText("EternalBlue (MS17-010)")).toBeInTheDocument();
  expect(fetchMock).toHaveBeenCalledWith(
    expect.stringContaining("/security-tools/network/attack-lab"),
    expect.objectContaining({
      body: JSON.stringify({
        asset_id: "asset-lab-1",
        profile: "VULN",
        capture_seconds: 10,
        ports: [22, 80, 443],
      }),
    })
  );
});

it("executa reconhecimento OSINT e mostra achados", async () => {
  const fetchMock = vi.fn(async () =>
    Response.json({
      target: "https://example.com",
      hostname: "example.com",
      resolved_ips: ["203.0.113.10"],
      dns: {
        a: ["203.0.113.10"],
        aaaa: [],
        mx: ["mail.example.com"],
        ns: ["ns1.example.com"],
        txt: ["v=spf1 -all"],
        cname: [],
        soa: [],
        spf: "v=spf1 -all",
        dmarc: "v=DMARC1; p=reject",
      },
      http: {
        reachable: true,
        status_code: 200,
        final_url: "https://example.com/",
        server: "nginx",
        powered_by: null,
        title: "Example",
        technologies: ["Nginx"],
        security_headers: { "Strict-Transport-Security": "max-age=63072000" },
        missing_security_headers: ["Content-Security-Policy"],
        robots_txt: true,
        sitemap_xml: false,
        security_txt: false,
        tls_verified: true,
        error: null,
      },
      rdap: {
        statuses: ["active"],
        registrar: "Example Registrar",
        events: { expiration: "2027-01-01T00:00:00Z" },
        nameservers: ["NS1.EXAMPLE.COM"],
      },
      certificate_transparency: { count: 2, names: ["example.com", "www.example.com"] },
      findings: [
        {
          finding_id: "OSINT-HEADER-Content-Security-Policy",
          severity: "MEDIUM",
          category: "CABECALHOS",
          title: "Cabeçalho de segurança ausente: Content-Security-Policy",
          description: "O servidor não retornou CSP.",
          evidence: "target=example.com",
          mitre_attack: "T1590",
          cwe_id: "CWE-79",
          remediation: "Adicione CSP.",
          confidence: "HIGH",
        },
      ],
      summary: {
        total: 1,
        by_severity: { CRITICAL: 0, HIGH: 0, MEDIUM: 1, LOW: 0, INFO: 0 },
        risk_level: "MEDIUM",
      },
    })
  );
  vi.stubGlobal("fetch", fetchMock);
  render(<SecurityToolsPanel token="test-token" assets={[]} />);
  fireEvent.click(screen.getByRole("button", { name: /OSINT & Recon/i }));
  fireEvent.change(screen.getByLabelText("Domínio ou URL"), {
    target: { value: "example.com" },
  });
  fireEvent.click(screen.getByRole("button", { name: /Executar reconhecimento/i }));

  expect(await screen.findByText("Achados de reconhecimento")).toBeInTheDocument();
  expect(
    screen.getByText(/Cabeçalho de segurança ausente: Content-Security-Policy/)
  ).toBeInTheDocument();
  expect(fetchMock).toHaveBeenCalledWith(
    expect.stringContaining("/security-tools/osint/recon"),
    expect.objectContaining({ method: "POST" })
  );
});

it("gera payloads web com codificação e comando cURL", async () => {
  const fetchMock = vi.fn(async () =>
    Response.json({
      category: "XSS",
      encoding: "URL",
      payloads: [
        {
          payload_id: "XSS-01",
          category: "XSS",
          name: "Script clássico",
          payload: "<script>alert(1)</script>",
          encoded: "%3Cscript%3Ealert%281%29%3C%2Fscript%3E",
          detection: "Reflexão do marcador.",
          impact: "Execução de JavaScript.",
          remediation: "Codificar saída.",
          waf_notes: "Teste variações.",
        },
      ],
      curl_command: "curl -sS -X GET 'https://lab-target' --get --data-urlencode 'q=...'",
      safety_notes: ["Use somente em alvos autorizados."],
    })
  );
  vi.stubGlobal("fetch", fetchMock);
  render(<SecurityToolsPanel token="test-token" assets={[]} />);
  fireEvent.click(screen.getByRole("button", { name: /Web Payload Lab/i }));
  fireEvent.click(screen.getByRole("button", { name: /Gerar payloads/i }));

  expect(await screen.findByText("Comando cURL sugerido")).toBeInTheDocument();
  expect(screen.getByText("<script>alert(1)</script>")).toBeInTheDocument();
  expect(fetchMock).toHaveBeenCalledWith(
    expect.stringContaining("/security-tools/attack/web-payloads"),
    expect.objectContaining({ method: "POST" })
  );
});

it("identifica hash no Credential Lab", async () => {
  const fetchMock = vi.fn(async () =>
    Response.json({
      candidates: [
        {
          hash_type: "bcrypt",
          confidence: "HIGH",
          hashcat_mode: 3200,
          john_format: "bcrypt",
          notes: "Hash lento com salt.",
        },
      ],
      commands: ["hashcat -m 3200 -a 0 hash.txt /usr/share/wordlists/rockyou.txt"],
      notes: ["Nenhum hash foi quebrado."],
    })
  );
  vi.stubGlobal("fetch", fetchMock);
  render(<SecurityToolsPanel token="test-token" assets={[]} />);
  fireEvent.click(screen.getByRole("button", { name: /Credential Lab/i }));
  fireEvent.change(screen.getByLabelText(/Hash ou blob de autenticação/), {
    target: { value: "$2b$12$abcdefghijklmnopqrstuv" },
  });
  fireEvent.click(screen.getByRole("button", { name: /Identificar formato/i }));

  expect(await screen.findByText("bcrypt")).toBeInTheDocument();
  expect(screen.getAllByText(/hashcat -m 3200/).length).toBeGreaterThan(0);
  expect(fetchMock).toHaveBeenCalledWith(
    expect.stringContaining("/security-tools/attack/credentials/hash"),
    expect.objectContaining({ method: "POST" })
  );
});

it("executa stress test limitado no DoS Resilience Lab", async () => {
  const fetchMock = vi.fn(async () =>
    Response.json({
      target: "http://lab-target/",
      duration_seconds: 1,
      total_requests: 5,
      successful_requests: 4,
      failed_requests: 1,
      status_codes: { "200": 4, "503": 1 },
      average_latency_ms: 12.5,
      p95_latency_ms: 20.0,
      requests_per_second: 5.0,
      error_rate_percent: 20.0,
      limits: {
        max_duration_seconds: 10,
        max_concurrency: 5,
        max_requests_per_second: 20,
      },
      notes: ["Teste limitado."],
      legal_warning: "Use somente em laboratório.",
    })
  );
  vi.stubGlobal("fetch", fetchMock);
  const labAsset = {
    id: "dos-lab-1",
    organization_id: "org-1",
    name: "Alvo de stress",
    target_url: "http://lab-target",
    hostname: "lab-target",
    asset_type: "DOMAIN" as const,
    environment: "LAB" as const,
    owner_name: "Equipe",
    owner_email: "ops@lab.local",
    tags: [],
    excluded_paths: [],
    risk_score: 0,
    authorization_status: "VERIFIED" as const,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
  };
  render(<SecurityToolsPanel token="test-token" assets={[labAsset]} />);
  fireEvent.click(screen.getByRole("button", { name: /DoS Resilience Lab/i }));
  fireEvent.change(screen.getByLabelText("Ativo LAB"), {
    target: { value: "dos-lab-1" },
  });
  fireEvent.click(
    screen.getByRole("button", { name: /Executar stress test controlado/i })
  );

  expect(await screen.findByText("Requisições")).toBeInTheDocument();
  expect(screen.getByText("20%")).toBeInTheDocument();
  expect(fetchMock).toHaveBeenCalledWith(
    expect.stringContaining("/security-tools/attack/dos-lab"),
    expect.objectContaining({ method: "POST" })
  );
});

it("gera roteiro WSTG no Pentest Assistant", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () =>
      Response.json({
        target_name: "Aplicação de Laboratório Local",
        asset_type: "WEB_APP",
        environment: "LAB",
        authorization_status: "MANUAL_UNVERIFIED",
        authorization_warning: "Modo de planejamento manual.",
        total_steps: 1,
        automated_covered_steps: 0,
        open_findings_count: 0,
        phases: [
          {
            phase_number: 1,
            name: "1. Reconhecimento e Superfície de Ataque",
            description: "Mapeamento passivo.",
            steps: [
              {
                step_id: "PT-01",
                wstg_ref: "WSTG-INFO-02",
                title: "Fingerprinting de servidor",
                objective: "Identificar banners.",
                safe_technique: "Inspecionar cabeçalhos.",
                mapped_checks: ["CHK-A07"],
                allowed_in_production: true,
                automated_status: "NOT_YET_RUN",
                related_findings_count: 0,
              },
            ],
          },
        ],
      })
    )
  );

  render(<SecurityToolsPanel token={null} assets={[]} />);
  fireEvent.click(
    screen.getByRole("button", { name: /Gerar Roteiro Guiado OWASP WSTG/i })
  );

  expect(
    await screen.findByText(/\[PT-01\] Fingerprinting de servidor/)
  ).toBeInTheDocument();
  expect(screen.getByText("CHK-A07")).toBeInTheDocument();
});

it("permite gerar e auditar senhas em Password Tools", async () => {
  const fetchMock = vi
    .fn()
    .mockResolvedValueOnce(
      Response.json({
        generated: "k9#Xp!2Vm7@Lq4$Tz8Wn",
        mode: "RANDOM",
        length: 20,
        entropy_bits: 131.0,
        strength_label: "Muito Forte",
      })
    )
    .mockResolvedValueOnce(
      Response.json({
        length: 20,
        score: 94,
        classification: "VERY_STRONG",
        pool_size: 94,
        keyspace_entropy_bits: 131.0,
        shannon_entropy_bits: 86.0,
        crack_time_offline_slow: "milhões de anos / séculos",
        crack_time_offline_fast: "milhões de anos / séculos",
        detected_patterns: [],
        compliance_checks: [
          {
            standard: "NIST SP 800-63B (Comprimento mínimo >= 8; recomendado >= 12)",
            passed: true,
            detail: "Comprimento atual: 20 caracteres.",
          },
        ],
        recommendations: ["Senha aderente às recomendações."],
      })
    );
  vi.stubGlobal("fetch", fetchMock);

  render(<SecurityToolsPanel token={null} assets={[]} />);
  fireEvent.click(screen.getByRole("button", { name: /Password Tools/i }));
  fireEvent.click(
    screen.getByRole("button", { name: /Gerar Credencial Segura/i })
  );

  expect(
    await screen.findByText("k9#Xp!2Vm7@Lq4$Tz8Wn")
  ).toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: /Auditar esta senha/i }));
  expect(await screen.findByText(/Score: 94\/100/)).toBeInTheDocument();
  expect(
    screen.getByText(/NIST SP 800-63B \(Comprimento mínimo/)
  ).toBeInTheDocument();
});

it("audita regras e simula pacote no Firewall Tester", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () =>
      Response.json({
        total_rules_parsed: 2,
        unparsed_lines: [],
        posture_score: 50,
        has_default_deny: false,
        parsed_rules: [
          {
            line_number: 1,
            raw: "ALLOW TCP 0.0.0.0/0 5432",
            action: "ALLOW",
            protocol: "TCP",
            source_cidr: "0.0.0.0/0",
            port_spec: "5432",
          },
        ],
        findings: [
          {
            severity: "CRITICAL",
            line_number: 1,
            title: "Serviço administrativo ou banco de dados exposto à internet",
            description: "Linha 1 libera 5432 para 0.0.0.0/0.",
            cwe_id: "CWE-284",
            remediation: "Restrinja o acesso via VPN.",
          },
        ],
        simulation: {
          verdict: "ALLOW",
          matched_line: 1,
          matched_rule: "ALLOW TCP 0.0.0.0/0 5432",
          explanation: "Pacote correspondeu à regra da linha 1 (ALLOW).",
        },
      })
    )
  );

  render(<SecurityToolsPanel token={null} assets={[]} />);
  fireEvent.click(screen.getByRole("button", { name: /Firewall Tester/i }));
  fireEvent.click(
    screen.getByRole("button", { name: /Carregar Regras de Laboratório/i })
  );
  fireEvent.click(
    screen.getByRole("button", { name: /Auditar Regras de Firewall/i })
  );

  expect(await screen.findByText(/Postura: 50\/100/)).toBeInTheDocument();
  expect(
    screen.getByText(/Resultado da Simulação: ALLOW/)
  ).toBeInTheDocument();
  expect(screen.getByText("CWE-284")).toBeInTheDocument();
});

it("escaneia Wi-Fi real via fallback do sensor local e exibe interface ativa e redes", async () => {
  const fetchMock = vi.fn(async (url: string) => {
    if (String(url).includes("/wifi/scan-local")) {
      return Response.json({
        available: false,
        source: "CONTAINER_NO_WIFI_RADIO",
        detail: "Container sem rádio Wi-Fi direto.",
      });
    }
    if (String(url).includes("127.0.0.1:8765/scan")) {
      return Response.json({
        available: true,
        host_os: "Windows",
        tool: "netsh",
        captured_at: "2026-11-21T03:55:00Z",
        raw_scan_output: "SSID 1 : Corp-Real\nAutenticação : WPA2-Personal\nCriptografia : CCMP",
        connected_interface_output: "SSID : Corp-Real\nCanal : 44\nSinal : 96%",
      });
    }
    return Response.json({
      total_networks: 1,
      overall_score: 82,
      evil_twin_suspected: false,
      connected_interface: {
        interface_name: "Wi-Fi",
        adapter_description: "Realtek 8822CE",
        state: "Conectado",
        ssid: "Corp-Real",
        bssid: "b4:c0:c3:01:d0:c0",
        radio_type: "802.11ac",
        authentication: "WPA2-Personal",
        encryption: "CCMP",
        channel: 44,
        signal_percent: 96,
      },
      assessments: [
        {
          ssid: "Corp-Real",
          bssid: "b4:c0:c3:01:d0:c0",
          security_grade: "B",
          authentication: "WPA2-Personal",
          encryption: "CCMP",
          radio_type: "802.11ax",
          band: "5 GHz",
          channel: 44,
          signal_percent: 96,
          issues_count: 0,
        },
      ],
      findings: [],
      hardening_checklist: [],
    });
  });
  vi.stubGlobal("fetch", fetchMock);

  render(<SecurityToolsPanel token={null} assets={[]} />);
  fireEvent.click(screen.getByRole("button", { name: /WiFi Auditor/i }));
  fireEvent.click(
    screen.getByRole("button", { name: /Escanear Wi-Fi Real Agora/i })
  );

  expect(
    await screen.findByText(/Conexão Wi-Fi Ativa: Corp-Real/)
  ).toBeInTheDocument();
  expect(
    screen.getByText(/Captura Real · Sensor Local 127\.0\.0\.1:8765/)
  ).toBeInTheDocument();
  expect(screen.getByText(/5 GHz · Ch 44 · 802\.11ax/)).toBeInTheDocument();
});

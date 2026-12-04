"use client";

import { useState, type FormEvent } from "react";
import { AlertTriangle, Crosshair, Loader2, Radar, ShieldAlert } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  analyzeNetworkCapture,
  fetchCveCandidates,
  runAttackLab,
  runNetworkInventory,
  type AssetResponse,
  type AttackFinding,
  type AttackLabResponse,
  type AttackSummary,
  type CaptureSummary,
  type CveCandidates,
  type NetworkInventory,
} from "@/lib/api";

const fieldClass = "rounded border border-slate-400 bg-transparent p-2";

type PortSelection = number[] | { port_start: number; port_end: number };

function parsePortSelection(raw: string): PortSelection | string {
  const interval = /^(\d{1,5})\s*-\s*(\d{1,5})$/.exec(raw.trim());
  if (interval) {
    const start = Number(interval[1]);
    const end = Number(interval[2]);
    if (start < 1 || end > 65535 || start > end) {
      return "Informe um intervalo crescente de portas entre 1 e 65535.";
    }
    return { port_start: start, port_end: end };
  }
  const entries = raw.trim().split(",").map((port) => port.trim()).filter(Boolean);
  const selection = entries.map(Number);
  if (
    entries.length === 0 ||
    entries.length > 32 ||
    entries.some((port) => !/^\d{1,5}$/.test(port)) ||
    selection.some((port) => port < 1 || port > 65535)
  ) {
    return "Informe até 32 portas separadas por vírgula ou um intervalo como 17-6657.";
  }
  return selection;
}

function severityVariant(
  severity: string
): "critical" | "warning" | "default" | "outline" | "success" | "secondary" {
  switch (severity) {
    case "CRITICAL":
      return "critical";
    case "HIGH":
      return "warning";
    case "MEDIUM":
      return "default";
    case "LOW":
      return "outline";
    default:
      return "secondary";
  }
}

function AttackFindingsSection({
  findings,
  summary,
  title,
}: {
  findings: AttackFinding[];
  summary: AttackSummary;
  title: string;
}) {
  return (
    <section aria-label={title} className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <ShieldAlert className="h-4 w-4 text-red-400" />
        <h3 className="text-sm font-semibold">{title}</h3>
        <Badge variant={summary.risk_level === "NONE" ? "success" : "critical"}>
          Risco {summary.risk_level}
        </Badge>
        {Object.entries(summary.by_severity)
          .filter(([, count]) => count > 0)
          .map(([severity, count]) => (
            <Badge key={severity} variant={severityVariant(severity)}>
              {severity}: {count}
            </Badge>
          ))}
      </div>
      {findings.length === 0 ? (
        <p className="text-xs text-slate-500">
          Nenhum indício compatível com as heurísticas foi encontrado. Isso não descarta
          comprometimento; correlate com logs do ativo.
        </p>
      ) : (
        <div className="space-y-2">
          {findings.map((finding) => (
            <article
              key={finding.finding_id}
              className="rounded-md border border-slate-200 dark:border-slate-800 p-3 space-y-1.5"
            >
              <div className="flex flex-wrap items-center gap-1.5">
                <Badge variant={severityVariant(finding.severity)}>
                  {finding.severity}
                </Badge>
                <Badge variant="outline">{finding.category}</Badge>
                {finding.mitre_attack && (
                  <Badge variant="outline">MITRE {finding.mitre_attack}</Badge>
                )}
                {finding.cwe_id && <Badge variant="outline">{finding.cwe_id}</Badge>}
                <Badge variant="secondary">Confiança {finding.confidence}</Badge>
              </div>
              <h4 className="text-sm font-semibold">{finding.title}</h4>
              <p className="text-xs text-slate-600 dark:text-slate-300">
                {finding.description}
              </p>
              <p className="text-xs font-mono break-all text-slate-500 dark:text-slate-400">
                {finding.evidence}
              </p>
              <p className="text-xs text-emerald-600 dark:text-emerald-400">
                <strong>Correção:</strong> {finding.remediation}
              </p>
            </article>
          ))}
        </div>
      )}
    </section>
  );
}

function CaptureSummarySection({
  summary,
  title = "Resumo da captura",
}: {
  summary: CaptureSummary;
  title?: string;
}) {
  return (
    <section aria-label={title} className="space-y-3">
      <p className="text-sm font-semibold">{title}</p>
      <p className="text-xs">
        {summary.packets} pacotes analisados
        {summary.packet_limit_reached ? " (limite de análise atingido)" : ""}
      </p>
      <dl className="grid grid-cols-2 gap-1 text-xs sm:grid-cols-3">
        {Object.entries(summary.protocols).map(([protocol, count]) => (
          <div key={protocol} className="flex justify-between gap-2 rounded bg-slate-100 dark:bg-slate-900/60 px-2 py-1">
            <dt>{protocol}</dt>
            <dd className="font-semibold">{count}</dd>
          </div>
        ))}
      </dl>
      {summary.conversations.length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr>
                <th>Origem</th>
                <th>Destino</th>
                <th>Pacotes</th>
              </tr>
            </thead>
            <tbody>
              {summary.conversations.map((row) => (
                <tr key={JSON.stringify([row.source, row.destination])}>
                  <td className="font-mono">{row.source}</td>
                  <td className="font-mono">{row.destination}</td>
                  <td>{row.packets}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {summary.attack_indicators && summary.attack_summary && (
        <AttackFindingsSection
          findings={summary.attack_indicators}
          summary={summary.attack_summary}
          title="Ataques detectados na captura"
        />
      )}
    </section>
  );
}

export function NetworkToolsWorkspace({
  token,
  assets = [],
}: {
  token: string | null;
  assets?: AssetResponse[];
}) {
  const [mode, setMode] = useState<"inventory" | "lab">("inventory");
  const [targetUrl, setTargetUrl] = useState("");
  const [ports, setPorts] = useState("");
  const [capture, setCapture] = useState<File>();
  const [inventory, setInventory] = useState<NetworkInventory>();
  const [summary, setSummary] = useState<CaptureSummary>();
  const [cves, setCves] = useState<CveCandidates>();
  const [labAssetId, setLabAssetId] = useState("");
  const [labProfile, setLabProfile] = useState<"RECON" | "VULN">("RECON");
  const [labPorts, setLabPorts] = useState("22,80,443");
  const [captureSeconds, setCaptureSeconds] = useState(10);
  const [labResult, setLabResult] = useState<AttackLabResponse>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const labAssets = assets.filter(
    (asset) => asset.environment === "LAB" && asset.authorization_status === "VERIFIED"
  );

  async function scan(event: FormEvent) {
    event.preventDefault();
    if (!token || !targetUrl.trim() || busy) return;
    setInventory(undefined);
    setCves(undefined);
    let url: URL;
    try {
      url = new URL(targetUrl.trim());
      if (!["http:", "https:"].includes(url.protocol)) throw new Error();
    } catch {
      setError("Informe um link HTTP ou HTTPS válido.");
      return;
    }
    if (!ports.trim()) {
      setPorts(url.port || (url.protocol === "https:" ? "443" : "80"));
    }
    const parsed = parsePortSelection(
      ports.trim() || url.port || (url.protocol === "https:" ? "443" : "80")
    );
    if (typeof parsed === "string") {
      setError(parsed);
      return;
    }
    setError("");
    setBusy(true);
    try {
      setInventory(await runNetworkInventory(token, url.href, parsed));
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "Falha no inventário.");
    } finally {
      setBusy(false);
    }
  }

  async function lookup(cpe: string) {
    if (!token || busy) return;
    setCves(undefined);
    setError("");
    setBusy(true);
    try {
      setCves(await fetchCveCandidates(token, cpe));
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "Falha na consulta de CVEs.");
    } finally {
      setBusy(false);
    }
  }

  async function inspect(event: FormEvent) {
    event.preventDefault();
    if (!token || !capture || busy) return;
    setSummary(undefined);
    setError("");
    setBusy(true);
    try {
      setSummary(await analyzeNetworkCapture(token, capture));
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "Falha na análise.");
    } finally {
      setBusy(false);
    }
  }

  async function runLab(event: FormEvent) {
    event.preventDefault();
    if (!token || !labAssetId || busy) return;
    const parsed = parsePortSelection(labPorts);
    if (typeof parsed === "string") {
      setError(parsed);
      return;
    }
    setError("");
    setLabResult(undefined);
    setBusy(true);
    try {
      const selection = Array.isArray(parsed) ? { ports: parsed } : parsed;
      setLabResult(
        await runAttackLab(token, {
          asset_id: labAssetId,
          profile: labProfile,
          capture_seconds: captureSeconds,
          ...selection,
        })
      );
    } catch (failure) {
      setError(
        failure instanceof Error ? failure.message : "Falha no laboratório de ataques."
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Crosshair className="h-5 w-5 text-sky-400" />
          Nmap e TShark · Inventário, Ataques Controlados e Detecção
        </CardTitle>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Inventário autorizado, scripts NSE não destrutivos em ativos LAB e correlação de
          capturas PCAP/PCAPNG com heurísticas de ataque.
        </p>
      </CardHeader>
      <CardContent className="space-y-6">
        <div className="flex flex-wrap gap-2">
          <Button
            type="button"
            size="sm"
            variant={mode === "inventory" ? "default" : "outline"}
            onClick={() => setMode("inventory")}
          >
            Inventário Nmap
          </Button>
          <Button
            type="button"
            size="sm"
            variant={mode === "lab" ? "default" : "outline"}
            onClick={() => setMode("lab")}
          >
            Laboratório de ataques
          </Button>
        </div>

        {mode === "inventory" ? (
          <>
            <form className="grid gap-3" onSubmit={scan}>
              <label className="grid gap-1">
                Link do destino
                <input
                  className={fieldClass}
                  type="url"
                  placeholder="https://app.exemplo.com"
                  value={targetUrl}
                  onChange={(event) => setTargetUrl(event.target.value)}
                  required
                />
              </label>
              <label className="grid gap-1">
                Portas TCP (opcional)
                <input
                  className={fieldClass}
                  placeholder="80, 443 ou 17-6657"
                  value={ports}
                  onChange={(event) => setPorts(event.target.value)}
                />
                <span className="text-xs text-slate-500">
                  Em branco, usa a porta do link. Intervalos são enviados ao Nmap após a
                  validação de escopo no servidor.
                </span>
              </label>
              <Button type="submit" disabled={!token || !targetUrl.trim() || busy}>
                Rodar Nmap
              </Button>
            </form>

            {inventory && (
              <section aria-label="Resultado do inventário" className="space-y-2">
                <p>Endereço verificado {inventory.address}</p>
                <p className="text-xs text-slate-500">
                  Confirme o produto e a versão com o fornecedor antes de associar uma CVE.
                </p>
                {inventory.ports.length ? (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-sm">
                      <thead>
                        <tr>
                          <th>Porta</th>
                          <th>Estado</th>
                          <th>Serviço</th>
                          <th>Produto e versão</th>
                        </tr>
                      </thead>
                      <tbody>
                        {inventory.ports.map((row) => (
                          <tr key={row.port}>
                            <td>{row.port}</td>
                            <td>{row.state}</td>
                            <td>{row.service ?? "—"}</td>
                            <td>
                              {[row.product, row.version].filter(Boolean).join(" ") || "—"}
                              {row.cpes.map((cpe) => (
                                <div key={cpe} className="break-all text-xs">
                                  {cpe}
                                  {/^cpe:\/a:(?:[a-z0-9._-]+:){2}[a-z0-9._-]+$/i.test(cpe) && (
                                    <Button
                                      type="button"
                                      variant="outline"
                                      disabled={!token || busy}
                                      onClick={() => void lookup(cpe)}
                                    >
                                      Consultar CVEs na NVD
                                    </Button>
                                  )}
                                </div>
                              ))}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p>Nenhum detalhe de porta retornado.</p>
                )}
              </section>
            )}

            {cves && (
              <section aria-label="Indícios de vulnerabilidade" className="space-y-3">
                <p className="break-all">Evidência de identificação {cves.cpe}</p>
                <p>
                  {cves.candidates.length} de {cves.total} associações publicadas na NVD.
                </p>
                {cves.candidates.length === 0 && (
                  <p>Nenhuma associação retornada para essa versão.</p>
                )}
                <ul className="space-y-3">
                  {cves.candidates.map((cve) => (
                    <li key={cve.id} className="space-y-1">
                      <a
                        className="underline"
                        href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.id)}`}
                        target="_blank"
                        rel="noreferrer"
                      >
                        {cve.id}
                      </a>
                      {cve.has_metasploit_reference && (
                        <p>O registro público cita o Metasploit.</p>
                      )}
                      <p>{cve.description}</p>
                      <p>
                        Consulte os avisos do fornecedor no registro para verificar versões
                        afetadas e correções.
                      </p>
                    </li>
                  ))}
                </ul>
              </section>
            )}

            <form className="grid gap-3 border-t border-slate-200 dark:border-slate-800 pt-4" onSubmit={inspect}>
              <label className="grid gap-1">
                Captura PCAP ou PCAPNG (até 8 MiB)
                <input
                  className={fieldClass}
                  type="file"
                  accept=".pcap,.pcapng"
                  onChange={(event) => setCapture(event.target.files?.[0])}
                />
              </label>
              <Button type="submit" disabled={!token || !capture || busy}>
                Analisar com TShark
              </Button>
            </form>

            {summary && <CaptureSummarySection summary={summary} />}
          </>
        ) : (
          <div className="space-y-5">
            <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200 flex items-start gap-2">
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
              <span>
                Modo restrito a ativos <strong>LAB</strong> com autorização{" "}
                <strong>VERIFIED</strong> e bloqueado em produção. Os perfis usam apenas
                scripts NSE de reconhecimento e detecção, sem exploração destrutiva, DoS ou
                força bruta.
              </span>
            </div>

            {labAssets.length === 0 ? (
              <p className="text-sm text-slate-500 dark:text-slate-400">
                Cadastre e verifique a autorização de um ativo LAB para habilitar o
                laboratório de ataques.
              </p>
            ) : (
              <form className="grid gap-3" onSubmit={runLab}>
                <label className="grid gap-1">
                  Ativo de laboratório
                  <select
                    className={fieldClass}
                    value={labAssetId}
                    onChange={(event) => setLabAssetId(event.target.value)}
                    required
                  >
                    <option value="">Selecione um ativo LAB verificado</option>
                    {labAssets.map((asset) => (
                      <option key={asset.id} value={asset.id}>
                        {asset.name} ({asset.hostname})
                      </option>
                    ))}
                  </select>
                </label>
                <div className="grid gap-3 sm:grid-cols-3">
                  <label className="grid gap-1">
                    Perfil de ataque
                    <select
                      className={fieldClass}
                      value={labProfile}
                      onChange={(event) =>
                        setLabProfile(event.target.value as "RECON" | "VULN")
                      }
                    >
                      <option value="RECON">Reconhecimento NSE</option>
                      <option value="VULN">Detecção de vulnerabilidades</option>
                    </select>
                  </label>
                  <label className="grid gap-1">
                    Portas TCP
                    <input
                      className={fieldClass}
                      value={labPorts}
                      onChange={(event) => setLabPorts(event.target.value)}
                      placeholder="22,80,443 ou 1-1024"
                    />
                  </label>
                  <label className="grid gap-1">
                    Captura TShark
                    <select
                      className={fieldClass}
                      value={captureSeconds}
                      onChange={(event) => setCaptureSeconds(Number(event.target.value))}
                    >
                      <option value={0}>Sem captura ao vivo</option>
                      <option value={5}>5 segundos</option>
                      <option value={10}>10 segundos</option>
                      <option value={20}>20 segundos</option>
                      <option value={30}>30 segundos</option>
                    </select>
                  </label>
                </div>
                <Button type="submit" disabled={!token || !labAssetId || busy}>
                  {busy ? (
                    <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                  ) : (
                    <Radar className="h-4 w-4 mr-2" />
                  )}
                  Executar ataque controlado
                </Button>
              </form>
            )}

            {labResult && (
              <div className="space-y-4 border-t border-slate-200 dark:border-slate-800 pt-4">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <Badge variant="outline">Endereço {labResult.address}</Badge>
                  <Badge variant="outline">Perfil {labResult.profile}</Badge>
                  <Badge variant="outline">{labResult.ports.length} porta(s)</Badge>
                  <Badge variant="outline">{labResult.scripts.length} script(s) NSE</Badge>
                </div>
                <AttackFindingsSection
                  findings={labResult.findings}
                  summary={labResult.summary}
                  title="Achados do ataque controlado"
                />
                {labResult.scripts.length > 0 && (
                  <details className="rounded-md border border-slate-200 dark:border-slate-800 p-3">
                    <summary className="cursor-pointer text-xs font-semibold">
                      Saída dos scripts NSE ({labResult.scripts.length})
                    </summary>
                    <ul className="mt-2 space-y-2">
                      {labResult.scripts.map((script, index) => (
                        <li key={`${script.id}-${script.port ?? "host"}-${index}`} className="text-xs">
                          <div className="font-mono font-semibold">
                            {script.id}
                            {script.port ? ` · porta ${script.port}` : " · host"}
                          </div>
                          <pre className="mt-1 overflow-x-auto rounded bg-slate-950 p-2 text-[11px] text-slate-200">
                            {script.output}
                          </pre>
                        </li>
                      ))}
                    </ul>
                  </details>
                )}
                <div className="rounded-md border border-slate-200 dark:border-slate-800 p-3 space-y-2">
                  <p className="text-sm font-semibold">Captura TShark correlacionada</p>
                  <p className="text-xs text-slate-500">{labResult.capture.detail}</p>
                  {labResult.capture.available && labResult.capture.summary && (
                    <CaptureSummarySection
                      summary={labResult.capture.summary}
                      title="Tráfego capturado durante o ataque"
                    />
                  )}
                </div>
              </div>
            )}
          </div>
        )}

        {busy && <p role="status">Processando…</p>}
        {error && (
          <p role="alert" className="text-xs text-red-400">
            {error}
          </p>
        )}
      </CardContent>
    </Card>
  );
}

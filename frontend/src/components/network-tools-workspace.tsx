"use client";

import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  analyzeNetworkCapture,
  fetchCveCandidates,
  runNetworkInventory,
  type CaptureSummary,
  type CveCandidates,
  type NetworkInventory,
} from "@/lib/api";

const fieldClass = "rounded border border-slate-400 bg-transparent p-2";

export function NetworkToolsWorkspace({ token }: { token: string | null }) {
  const [targetUrl, setTargetUrl] = useState("");
  const [ports, setPorts] = useState("");
  const [capture, setCapture] = useState<File>();
  const [inventory, setInventory] = useState<NetworkInventory>();
  const [summary, setSummary] = useState<CaptureSummary>();
  const [cves, setCves] = useState<CveCandidates>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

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
    const interval = /^(\d{1,5})\s*-\s*(\d{1,5})$/.exec(ports.trim());
    let selection: number[] | { port_start: number; port_end: number };
    if (interval) {
      const start = Number(interval[1]);
      const end = Number(interval[2]);
      if (start < 1 || end > 65535 || start > end) {
        setError("Informe um intervalo crescente de portas entre 1 e 65535.");
        return;
      }
      selection = { port_start: start, port_end: end };
    } else {
      const entries = ports.trim()
        ? ports.split(",").map((port) => port.trim())
        : [url.port || (url.protocol === "https:" ? "443" : "80")];
      selection = entries.map(Number);
      if (entries.length > 32 || entries.some((port) => !/^\d{1,5}$/.test(port))
        || selection.some((port) => port < 1 || port > 65535)) {
        setError("Informe até 32 portas separadas por vírgula ou um intervalo como 17-6657.");
        return;
      }
    }
    setError("");
    setBusy(true);
    try {
      setInventory(await runNetworkInventory(token, url.href, selection));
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

  return (
    <Card>
      <CardHeader><CardTitle>Inventário e captura de rede</CardTitle></CardHeader>
      <CardContent className="space-y-6">
        <form className="grid gap-3" onSubmit={scan}>
          <label className="grid gap-1">
            Link do destino
            <input className={fieldClass} type="url" placeholder="https://app.exemplo.com"
              value={targetUrl} onChange={(event) => setTargetUrl(event.target.value)} required />
          </label>
          <label className="grid gap-1">
            Portas TCP (opcional)
            <input className={fieldClass} placeholder="80, 443 ou 17-6657" value={ports}
              onChange={(event) => setPorts(event.target.value)} />
            <span className="text-xs text-slate-500">Em branco, usa a porta do link. Intervalos exigem um ativo autorizado ou destino de laboratório.</span>
          </label>
          <Button type="submit" disabled={!token || !targetUrl.trim() || busy}>Rodar Nmap</Button>
        </form>
        {inventory && (
          <section aria-label="Resultado do inventário">
            <p>Endereço verificado {inventory.address}</p>
            <p>Confirme o produto e a versão com o fornecedor antes de associar uma CVE.</p>
            {inventory.ports.length ? (
              <table className="w-full text-left text-sm">
                <thead><tr><th>Porta</th><th>Estado</th><th>Serviço</th><th>Produto e versão</th></tr></thead>
                <tbody>
                  {inventory.ports.map((row) => (
                    <tr key={row.port}>
                      <td>{row.port}</td><td>{row.state}</td><td>{row.service ?? "—"}</td>
                      <td>
                        {[row.product, row.version].filter(Boolean).join(" ") || "—"}
                        {row.cpes.map((cpe) => (
                          <div key={cpe} className="break-all text-xs">
                            {cpe}
                            {/^cpe:\/a:(?:[a-z0-9._-]+:){2}[a-z0-9._-]+$/i.test(cpe) && (
                              <Button type="button" variant="outline" disabled={!token || busy}
                                onClick={() => void lookup(cpe)}>Consultar CVEs na NVD</Button>
                            )}
                          </div>
                        ))}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : <p>Nenhum detalhe de porta retornado.</p>}
          </section>
        )}
        {cves && (
          <section aria-label="Indícios de vulnerabilidade" className="space-y-3">
            <p className="break-all">Evidência de identificação {cves.cpe}</p>
            <p>{cves.candidates.length} de {cves.total} associações publicadas na NVD.</p>
            {cves.candidates.length === 0 && <p>Nenhuma associação retornada para essa versão.</p>}
            <ul className="space-y-3">
              {cves.candidates.map((cve) => (
                <li key={cve.id} className="space-y-1">
                  <a className="underline" href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.id)}`}
                    target="_blank" rel="noreferrer">{cve.id}</a>
                  {cve.has_metasploit_reference && <p>O registro público cita o Metasploit.</p>}
                  <p>{cve.description}</p>
                  <p>Consulte os avisos do fornecedor no registro para verificar versões afetadas e correções.</p>
                </li>
              ))}
            </ul>
          </section>
        )}
        <form className="grid gap-3" onSubmit={inspect}>
          <label className="grid gap-1">
            Captura PCAP ou PCAPNG (até 8 MiB)
            <input className={fieldClass} type="file" accept=".pcap,.pcapng"
              onChange={(event) => setCapture(event.target.files?.[0])} />
          </label>
          <Button type="submit" disabled={!token || !capture || busy}>Analisar com TShark</Button>
        </form>
        {summary && (
          <section aria-label="Resumo da captura">
            <p>{summary.packets} pacotes analisados</p>
            {summary.packet_limit_reached && <p>Limite de análise atingido.</p>}
            <dl>
              {Object.entries(summary.protocols).map(([protocol, count]) => (
                <div key={protocol} className="flex justify-between"><dt>{protocol}</dt><dd>{count}</dd></div>
              ))}
            </dl>
            {summary.conversations.length > 0 && (
              <table className="w-full text-left text-sm">
                <thead><tr><th>Origem</th><th>Destino</th><th>Pacotes</th></tr></thead>
                <tbody>
                  {summary.conversations.map((row) => (
                    <tr key={JSON.stringify([row.source, row.destination])}>
                      <td>{row.source}</td><td>{row.destination}</td><td>{row.packets}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
        )}
        {busy && <p role="status">Processando…</p>}
        {error && <p role="alert">{error}</p>}
      </CardContent>
    </Card>
  );
}

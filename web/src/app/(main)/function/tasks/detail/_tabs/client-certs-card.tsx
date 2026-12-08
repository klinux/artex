"use client";

import * as React from "react";

import { FileUpIcon, PlusIcon, TrashIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { TaskClientCert } from "@/lib/types";

// A PEM file is a few KiB; anything much larger is not a certificate or key.
const MAX_PEM_FILE = 64 * 1024;
const SOON_MS = 14 * 24 * 60 * 60 * 1000;

// Client certificates (mutual TLS): the capture proxy presents the entry for a
// host when a target of this task asks for a client certificate. The private
// key is write-only: it is sent once on upload and never comes back.
export function ClientCertsCard({ taskId }: { taskId: string }) {
  const [items, setItems] = React.useState<TaskClientCert[] | null>(null);
  const [error, setError] = React.useState("");
  const [host, setHost] = React.useState("");
  const [certPem, setCertPem] = React.useState("");
  const [keyPem, setKeyPem] = React.useState("");
  const [note, setNote] = React.useState("");
  const [adding, setAdding] = React.useState(false);

  const load = React.useCallback(() => {
    api
      .taskClientCerts(taskId)
      .then((r) => {
        setItems(r);
        setError("");
      })
      .catch((e) => setError((e as Error).message));
  }, [taskId]);

  React.useEffect(() => {
    load();
  }, [load]);

  async function readFile(e: React.ChangeEvent<HTMLInputElement>, set: (v: string) => void) {
    const file = e.target.files?.[0];
    e.target.value = ""; // the same file can be picked again
    if (!file) return;
    if (file.size > MAX_PEM_FILE) {
      setError(t("The file is too large for a PEM certificate or key"));
      return;
    }
    set(await file.text());
  }

  const ready = host.trim() !== "" && certPem.trim() !== "" && keyPem.trim() !== "";

  async function add() {
    if (!ready) return;
    setAdding(true);
    try {
      await api.addTaskClientCert(taskId, { host: host.trim(), cert_pem: certPem, key_pem: keyPem, note: note.trim() });
      setHost("");
      setCertPem("");
      setKeyPem("");
      setNote("");
      setError("");
      load();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setAdding(false);
    }
  }

  async function remove(id: number) {
    try {
      await api.deleteTaskClientCert(taskId, id);
      load();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("Client certificates (mTLS)")}</CardTitle>
        <CardDescription>
          {t(
            "When a target of this task requires a client certificate, the capture proxy presents the one registered for its host. The private key stays on the server and is never shown again or given to the agents. Needs traffic capture on and task isolation in audit or on mode.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {error ? <p className="text-destructive text-sm">{error}</p> : null}
        {items === null ? (
          <Skeleton className="h-16 w-full" />
        ) : items.length === 0 ? (
          <Empty>
            <EmptyHeader>
              <EmptyTitle>{t("No client certificates")}</EmptyTitle>
              <EmptyDescription>{t("Add one below for each host that requires mutual TLS.")}</EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : (
          <div className="flex flex-col divide-y">
            {items.map((c) => {
              const left = new Date(c.not_after).getTime() - Date.now();
              return (
                <div key={c.id} className="flex flex-wrap items-center gap-2 py-2.5">
                  <code className="font-medium text-sm">{c.host}</code>
                  <span className="truncate text-muted-foreground text-sm">{c.subject}</span>
                  {left <= 0 && <Badge variant="destructive">{t("expired")}</Badge>}
                  {left > 0 && left < SOON_MS && <Badge variant="secondary">{t("expires soon")}</Badge>}
                  <div className="ml-auto flex items-center gap-1">
                    <code className="rounded bg-muted px-2 py-0.5 text-xs" title={c.fingerprint}>
                      SHA-256 {c.fingerprint.slice(0, 16)}…
                    </code>
                    <Button
                      size="icon"
                      variant="ghost"
                      className="size-7"
                      aria-label={t("Delete client certificate")}
                      onClick={() => remove(c.id)}
                    >
                      <TrashIcon />
                    </Button>
                  </div>
                  <p className="w-full text-muted-foreground text-xs">
                    {t("Valid until {date} · added by {who}", {
                      date: new Date(c.not_after).toLocaleString(),
                      who: c.added_by || "—",
                    })}
                    {c.note ? ` · ${c.note}` : ""}
                  </p>
                </div>
              );
            })}
          </div>
        )}
        <div className="grid gap-2">
          <Input
            placeholder={t("host (e.g. api.target.example.com)")}
            value={host}
            onChange={(e) => setHost(e.target.value)}
          />
          <div className="grid gap-2 sm:grid-cols-2">
            <PemField
              label={t("Certificate (PEM)")}
              placeholder="-----BEGIN CERTIFICATE-----"
              value={certPem}
              onChange={setCertPem}
              onFile={(e) => readFile(e, setCertPem)}
            />
            <PemField
              label={t("Private key (PEM)")}
              placeholder="-----BEGIN PRIVATE KEY-----"
              value={keyPem}
              onChange={setKeyPem}
              onFile={(e) => readFile(e, setKeyPem)}
            />
          </div>
          <div className="grid gap-2 sm:grid-cols-[1fr_auto]">
            <Input placeholder={t("note (optional)")} value={note} onChange={(e) => setNote(e.target.value)} />
            <Button variant="outline" disabled={adding || !ready} onClick={add}>
              <PlusIcon /> {t("Add")}
            </Button>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

function PemField({
  label,
  placeholder,
  value,
  onChange,
  onFile,
}: {
  label: string;
  placeholder: string;
  value: string;
  onChange: (v: string) => void;
  onFile: (e: React.ChangeEvent<HTMLInputElement>) => void;
}) {
  const fileRef = React.useRef<HTMLInputElement>(null);
  return (
    <div className="flex flex-col gap-1">
      <div className="flex items-center justify-between">
        <span className="text-muted-foreground text-xs">{label}</span>
        <Button size="sm" variant="ghost" className="h-6 px-2 text-xs" onClick={() => fileRef.current?.click()}>
          <FileUpIcon /> {t("Load file")}
        </Button>
        <input ref={fileRef} type="file" accept=".pem,.crt,.cer,.key,.txt" className="hidden" onChange={onFile} />
      </div>
      <Textarea
        className="h-28 font-mono text-xs"
        spellCheck={false}
        autoComplete="off"
        placeholder={placeholder}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
    </div>
  );
}

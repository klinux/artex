"use client";

import * as React from "react";

import { CopyIcon, PuzzleIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { api } from "@/lib/api";

// The browser extension (extension/) cannot read the HttpOnly session cookie, so
// it sends a separate token that is good only for POST /api/traffic/ingest. The
// token is shown once, in this component's state, and never stored by the console.
export function ExtensionTokenCard() {
  const [token, setToken] = React.useState("");
  const [expires, setExpires] = React.useState(0);
  const [busy, setBusy] = React.useState(false);

  const mint = () => {
    setBusy(true);
    api
      .mintIngestToken()
      .then((r) => {
        setToken(r.token);
        setExpires(r.expires_at);
      })
      .catch((e) => toast.error(t("Token generation failed: {error}", { error: (e as Error).message })))
      .finally(() => setBusy(false));
  };

  const copy = () => {
    navigator.clipboard
      .writeText(token)
      .then(() => toast.success(t("Copied")))
      .catch(() => toast.error(t("Copy failed")));
  };

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <PuzzleIcon className="size-4" />
          {t("Browser extension token")}
        </CardTitle>
        <CardDescription>
          {t(
            "Paste this token into the ARTEX Traffic Capture extension. It can only upload captured traffic (POST /api/traffic/ingest), is valid for 30 days, and is revoked when the password changes. It is shown once; generate a new one if you lose it.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <Button type="button" variant="outline" className="self-start" disabled={busy} onClick={mint}>
          {t("Generate extension token")}
        </Button>
        {token && (
          <div className="flex flex-col gap-1.5">
            <div className="flex gap-2">
              <Input readOnly value={token} aria-label={t("Browser extension token")} className="font-mono text-xs" />
              <Button type="button" variant="outline" size="icon" onClick={copy} aria-label={t("Copy")}>
                <CopyIcon className="size-4" />
              </Button>
            </div>
            {expires > 0 && (
              <p className="text-xs text-muted-foreground">
                {t("Expires {date}", { date: new Date(expires * 1000).toLocaleString() })}
              </p>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

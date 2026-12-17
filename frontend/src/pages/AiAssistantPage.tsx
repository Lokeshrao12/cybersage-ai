import React, { useState } from "react";
import { Bot, BrainCircuit, Send } from "lucide-react";
import { api } from "@/services/api";
import { Button, Card, CardHeader } from "@/components/ui";

const SUGGESTED_QUESTIONS = [
  "Have we encountered IP 198.51.100.44 before?",
  "Have we seen similar brute-force activity?",
  "Which remediation worked previously?",
  "Are there recurring attack patterns?",
  "What knowledge has the agent learned?",
];

export function AiAssistantPage() {
  const [question, setQuestion] = useState("");
  const [exchanges, setExchanges] = useState<Array<{ q: string; res: any }>>([]);
  const [loading, setLoading] = useState(false);

  const ask = async (qText: string) => {
    if (!qText.trim()) return;
    setLoading(true);
    try {
      const res = await api.queryAssistant({ question: qText.trim(), use_hindsight: true });
      setExchanges((prev) => [{ q: qText.trim(), res }, ...prev]);
      setQuestion("");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-white">SOC AI Investigation Assistant</h1>
        <p className="text-xs text-slate-400">
          Memory-grounded SOC analyst assistant querying Hindsight (Recall + Reflect) and PostgreSQL incident evidence.
        </p>
      </div>

      <Card className="p-5">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            ask(question);
          }}
          className="flex gap-2"
        >
          <input
            type="text"
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            placeholder="Ask CyberSage AI about historical incidents, IPs, remediations, or next steps..."
            className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-xs text-white focus:border-cyan-500 focus:outline-none"
          />
          <Button type="submit" disabled={loading || !question.trim()}>
            <Send className="h-3.5 w-3.5" /> {loading ? "Querying..." : "Investigate Query"}
          </Button>
        </form>

        <div className="mt-3 flex flex-wrap gap-2">
          {SUGGESTED_QUESTIONS.map((q) => (
            <button
              key={q}
              type="button"
              onClick={() => ask(q)}
              className="rounded-full border border-slate-700 bg-slate-900 px-3 py-1 text-[11px] text-slate-300 hover:border-cyan-500/50 hover:text-cyan-300"
            >
              {q}
            </button>
          ))}
        </div>
      </Card>

      <div className="space-y-4">
        {exchanges.map((ex, idx) => (
          <Card key={idx}>
            <CardHeader
              title={ex.q}
              subtitle={`LLM: ${ex.res.llm_mode} · Recalled: ${ex.res.recalled_memories?.length || 0} Hindsight memories`}
            />
            <div className="space-y-3 p-5 text-xs">
              {ex.res.warning && (
                <div className="rounded border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-200">
                  {ex.res.warning}
                </div>
              )}
              <div className="whitespace-pre-wrap leading-relaxed text-slate-200">{ex.res.answer}</div>
              {(ex.res.recalled_memories || []).length > 0 && (
                <div className="rounded-lg border border-cyan-500/20 bg-cyan-950/15 p-3">
                  <div className="mb-1.5 flex items-center gap-1.5 text-[11px] font-semibold text-cyan-300">
                    <BrainCircuit className="h-3.5 w-3.5" /> Hindsight Provenance
                  </div>
                  {ex.res.recalled_memories.slice(0, 3).map((m: any) => (
                    <div key={m.id} className="mt-1 text-[11px] text-slate-300">
                      • [{m.category} | score {m.score}] {m.text.slice(0, 180)}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </Card>
        ))}
        {exchanges.length === 0 && (
          <Card className="p-8 text-center text-xs text-slate-500">
            <Bot className="mx-auto mb-2 h-6 w-6 text-cyan-400" />
            Select a suggested SOC question or ask your own above.
          </Card>
        )}
      </div>
    </div>
  );
}

"use client";

import React, { useState } from "react";
import { Check, X, CreditCard, Mail, ShieldCheck, ExternalLink } from "lucide-react";

const CHECKOUT_URLS: Record<string, string> = {
  pro: process.env.NEXT_PUBLIC_CHECKOUT_PRO_URL || "",
  growth: process.env.NEXT_PUBLIC_CHECKOUT_GROWTH_URL || "",
  enterprise: process.env.NEXT_PUBLIC_CHECKOUT_ENTERPRISE_URL || "",
};

export default function PricingView() {
  const [isAnnual, setIsAnnual] = useState(true);
  const [selectedPlan, setSelectedPlan] = useState<{ name: string; price: string; period?: string } | null>(null);
  const [buyerEmail, setBuyerEmail] = useState("");
  const [githubOrg, setGithubOrg] = useState("");
  const [paymentMethod, setPaymentMethod] = useState("Card / UPI / Razorpay Link");

  const plans = [
    {
      name: "Free Community",
      price: "$0",
      sub: "Free forever for public open-source repos",
      features: [
        "100% Offline AST scanner",
        "Sub-16ms latency gate",
        "Public GitHub repositories",
        "CLI local integration",
        "Community support",
      ],
      buttonText: "Current Plan",
      featured: false,
    },
    {
      name: "Developer Pro",
      price: isAnnual ? "$10" : "$1",
      period: isAnnual ? "/year" : "/month",
      sub: isAnnual ? "$10 billed annually • Single engineers" : "$1 billed monthly • Personal projects",
      features: [
        "Unlimited private repos (1 seat)",
        "Automated PR review bot",
        "1-Click surgical code healing",
        "VS Code lightbulb quick-fixes",
        "Standard CI/CD execution queue",
      ],
      buttonText: "Upgrade Developer Pro",
      featured: false,
    },
    {
      name: "Growth Team",
      price: isAnnual ? "$990" : "$99",
      period: isAnnual ? "/year" : "/month",
      sub: isAnnual ? "$990 billed annually (Save $198) • Teams" : "$99 billed monthly • High-speed startups",
      badge: "Most Popular For Startups",
      features: [
        "Up to 15 engineers (Zero per-seat tax)",
        "Unlimited private repositories",
        "Automated PR merge blocker gate",
        "SOC 2 / ISO-27001 Pre-Audit Generator",
        "Pytest self-healing test engine",
        "Priority CI queue & SLA response",
      ],
      buttonText: "Upgrade Growth Team",
      featured: true,
    },
    {
      name: "Global Enterprise",
      price: isAnnual ? "$4,990" : "$499",
      period: isAnnual ? "/year" : "/month",
      sub: isAnnual ? "$4,990 billed annually (Save $998)" : "$499 billed monthly • Large organizations",
      features: [
        "Unlimited engineers & orgs",
        "100% air-gapped Docker runner",
        "Custom AST rules & proprietary patterns",
        "Signed executive compliance audits",
        "SOC 2, HIPAA, PCI-DSS exports",
        "24/7 Priority SLA & dedicated lead",
      ],
      buttonText: "Contact Enterprise",
      featured: false,
    },
  ];

  return (
    <div className="flex-1 p-6 lg:p-8 overflow-y-auto space-y-8 max-w-6xl mx-auto">
      {/* Title & Billing Toggle */}
      <div className="text-center max-w-2xl mx-auto space-y-3">
        <h2 className="text-2xl font-bold tracking-tight text-white font-sans">
          Zero Per-Seat Developer Tax. Predictable Enterprise Pricing.
        </h2>
        <p className="text-xs text-zinc-400 leading-relaxed">
          Legacy security vendors charge $50–$95/seat/month. Kavach AI delivers flat-rate, sub-16ms AST security gates that scale with your code, not your headcount.
        </p>

        {/* Toggle */}
        <div className="inline-flex items-center gap-1 p-1 rounded-full bg-white/[0.04] border border-white/[0.08] mt-3">
          <button
            onClick={() => setIsAnnual(false)}
            className={`px-3.5 py-1.5 rounded-full text-xs font-medium transition-all ${
              !isAnnual ? "bg-white/[0.08] text-white shadow-sm font-semibold" : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            Monthly Billing
          </button>
          <button
            onClick={() => setIsAnnual(true)}
            className={`px-3.5 py-1.5 rounded-full text-xs font-medium transition-all flex items-center gap-1.5 ${
              isAnnual ? "bg-white/[0.08] text-white shadow-sm font-semibold" : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <span>Annual (2 Months Free)</span>
            <span className="text-[10px] font-mono px-1.5 py-0.2 rounded-full bg-emerald-500/15 text-emerald-400 border border-emerald-500/20">
              Save $198+
            </span>
          </button>
        </div>
      </div>

      {/* 4 Cards Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        {plans.map((p, idx) => (
          <div
            key={idx}
            className={`rounded-xl p-5 flex flex-col justify-between relative transition-all card-top-shine ${
              p.featured
                ? "bg-[#111114] border border-emerald-500/40 shadow-[0_0_24px_rgba(16,185,129,0.1)]"
                : "bg-[#111114] border border-white/[0.08] hover:border-white/[0.14]"
            }`}
          >
            {p.badge && (
              <div className="absolute -top-3 left-1/2 -translate-x-1/2 px-2.5 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-400 text-[10px] font-mono font-semibold whitespace-nowrap">
                {p.badge}
              </div>
            )}

            <div>
              <div className="text-xs font-semibold text-white mb-1">{p.name}</div>
              <div className="flex items-baseline gap-1 my-3">
                <span className="text-2xl font-bold font-mono tabular-nums text-white">{p.price}</span>
                {p.period && <span className="text-xs text-zinc-500 font-mono">{p.period}</span>}
              </div>
              <p className="text-[11px] text-zinc-400 min-h-[32px] leading-relaxed mb-4">{p.sub}</p>

              <div className="space-y-2 border-t border-white/[0.06] pt-4 mb-6">
                {p.features.map((f, fi) => (
                  <div key={fi} className="flex items-start gap-2 text-xs text-zinc-300">
                    <Check className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                    <span className="leading-tight text-[11.5px]">{f}</span>
                  </div>
                ))}
              </div>
            </div>

            <button
              onClick={() => {
                if (p.name.includes("Free")) {
                  window.open("https://github.com/marketplace/actions/kavach-ai-security-inspector", "_blank", "noopener,noreferrer");
                  return;
                }
                const directUrl = p.name.includes("Developer")
                  ? CHECKOUT_URLS.pro
                  : p.name.includes("Growth")
                  ? CHECKOUT_URLS.growth
                  : CHECKOUT_URLS.enterprise;
                if (directUrl) {
                  window.open(directUrl, "_blank", "noopener,noreferrer");
                } else {
                  setSelectedPlan({ name: p.name, price: p.price, period: p.period });
                }
              }}
              className={`w-full py-2 rounded-lg text-xs font-semibold transition-all active:scale-[0.98] ${
                p.featured
                  ? "bg-emerald-500 hover:bg-emerald-400 text-zinc-950 shadow-sm"
                  : "bg-white/[0.04] hover:bg-white/[0.08] text-zinc-200 border border-white/[0.08]"
              }`}
            >
              {p.name.includes("Free") ? "Install Free on GitHub" : p.buttonText}
            </button>
          </div>
        ))}
      </div>

      {/* ROI Table */}
      <div className="rounded-xl bg-[#111114] border border-white/[0.08] overflow-hidden card-top-shine">
        <div className="p-4 bg-white/[0.02] border-b border-white/[0.08] flex items-center justify-between">
          <span className="text-xs font-semibold uppercase tracking-wider text-white">
            Transparent ROI: Kavach AI vs Legacy Security Scanners
          </span>
          <span className="text-[11px] font-mono font-medium text-emerald-400 bg-emerald-500/10 px-2.5 py-0.5 rounded border border-emerald-500/20">
            Save $3,810+ Every Single Year
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs border-collapse">
            <thead>
              <tr className="border-b border-white/[0.08] text-zinc-500 uppercase tracking-wider text-[10.5px] font-mono bg-white/[0.01]">
                <th className="py-3 px-4 font-medium">Feature / Metric</th>
                <th className="py-3 px-4 bg-emerald-500/[0.06] text-emerald-400 border-x border-emerald-500/20 font-semibold">
                  Kavach AI (Growth Team)
                </th>
                <th className="py-3 px-4 font-medium">Semgrep Team</th>
                <th className="py-3 px-4 font-medium">Snyk Developer</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.04] text-zinc-300">
              <tr className="hover:bg-white/[0.02] transition-colors">
                <td className="py-3 px-4 font-medium text-white">Monthly Cost</td>
                <td className="py-3 px-4 bg-emerald-500/[0.03] text-emerald-400 border-x border-emerald-500/20 font-semibold font-mono tabular-nums">$99 / month</td>
                <td className="py-3 px-4 font-mono tabular-nums text-zinc-400">$400 / month</td>
                <td className="py-3 px-4 font-mono tabular-nums text-zinc-400">$500 / month</td>
              </tr>
              <tr className="hover:bg-white/[0.02] transition-colors">
                <td className="py-3 px-4 font-medium text-white">Annual Subscription</td>
                <td className="py-3 px-4 bg-emerald-500/[0.03] text-emerald-400 border-x border-emerald-500/20 font-semibold font-mono tabular-nums">$990 / year</td>
                <td className="py-3 px-4 font-mono tabular-nums text-zinc-400">$4,800 / year</td>
                <td className="py-3 px-4 font-mono tabular-nums text-zinc-400">$6,000 / year</td>
              </tr>
              <tr className="hover:bg-white/[0.02] transition-colors">
                <td className="py-3 px-4 font-medium text-white">Per-Seat Developer Tax</td>
                <td className="py-3 px-4 bg-emerald-500/[0.03] text-emerald-400 border-x border-emerald-500/20 font-semibold font-mono tabular-nums">$0 (Zero Per-Seat Fee)</td>
                <td className="py-3 px-4 text-zinc-400 font-mono">$40 to $65 / seat / mo</td>
                <td className="py-3 px-4 text-zinc-400 font-mono">$50 to $95 / seat / mo</td>
              </tr>
              <tr className="hover:bg-white/[0.02] transition-colors">
                <td className="py-3 px-4 font-medium text-white">CI/CD Scan Latency</td>
                <td className="py-3 px-4 bg-emerald-500/[0.03] text-emerald-400 border-x border-emerald-500/20 font-semibold font-mono tabular-nums">&lt; 16ms (Instant AST)</td>
                <td className="py-3 px-4 text-zinc-400 font-mono">2 to 8 seconds</td>
                <td className="py-3 px-4 text-zinc-400 font-mono">15 to 45 seconds</td>
              </tr>
              <tr className="hover:bg-white/[0.02] transition-colors">
                <td className="py-3 px-4 font-medium text-white">1-Click Auto-Remediation</td>
                <td className="py-3 px-4 bg-emerald-500/[0.03] text-emerald-400 border-x border-emerald-500/20 font-semibold font-mono">Included (Direct Diffs)</td>
                <td className="py-3 px-4 text-zinc-400">Manual developer edits</td>
                <td className="py-3 px-4 text-zinc-400">Frequent breakages</td>
              </tr>
              <tr className="bg-emerald-500/10 font-bold">
                <td className="py-3.5 px-4 text-white">Annual Team Cost</td>
                <td className="py-3.5 px-4 text-emerald-400 border-x border-emerald-500/30 font-mono text-sm tabular-nums">$990 / year</td>
                <td className="py-3.5 px-4 text-red-400 font-mono text-sm tabular-nums">$4,800 / year</td>
                <td className="py-3.5 px-4 text-red-400 font-mono text-sm tabular-nums">$6,000 / year</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      {/* Instant Checkout / License Activation Modal */}
      {selectedPlan && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-md rounded-xl bg-[#111114] border border-white/[0.12] p-5 space-y-4 shadow-2xl">
            <div className="flex items-start justify-between">
              <div>
                <div className="flex items-center gap-1.5 text-emerald-400 text-[11px] font-mono uppercase tracking-wider">
                  <ShieldCheck className="w-3.5 h-3.5" />
                  <span>Instant License & Checkout</span>
                </div>
                <h3 className="text-base font-bold text-white mt-0.5">
                  {selectedPlan.name} — {selectedPlan.price}
                  <span className="text-xs font-normal text-zinc-400">{selectedPlan.period}</span>
                </h3>
              </div>
              <button
                onClick={() => setSelectedPlan(null)}
                className="p-1 rounded-md text-zinc-400 hover:text-white hover:bg-white/[0.06]"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <p className="text-xs text-zinc-400 leading-relaxed">
              Includes <strong className="text-zinc-200">30-Day VIP Enterprise Pilot (1 Month Free)</strong> for teams or immediate signed license issuance (`KAVACH-...`).
            </p>

            <div className="space-y-3">
              <div>
                <label className="block text-[11px] font-mono text-zinc-400 mb-1">Work / Developer Email</label>
                <input
                  type="email"
                  value={buyerEmail}
                  onChange={(e) => setBuyerEmail(e.target.value)}
                  placeholder="cto@company.com"
                  className="w-full px-3 py-2 rounded-lg bg-[#09090B] border border-white/[0.1] text-xs text-white outline-none focus:border-emerald-500/50"
                />
              </div>
              <div>
                <label className="block text-[11px] font-mono text-zinc-400 mb-1">GitHub Username / Organization</label>
                <input
                  type="text"
                  value={githubOrg}
                  onChange={(e) => setGithubOrg(e.target.value)}
                  placeholder="github.com/your-org"
                  className="w-full px-3 py-2 rounded-lg bg-[#09090B] border border-white/[0.1] text-xs text-white outline-none focus:border-emerald-500/50"
                />
              </div>
              <div>
                <label className="block text-[11px] font-mono text-zinc-400 mb-1">Preferred Payment Method</label>
                <select
                  value={paymentMethod}
                  onChange={(e) => setPaymentMethod(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-[#09090B] border border-white/[0.1] text-xs text-white outline-none focus:border-emerald-500/50"
                >
                  <option value="Card / UPI / Razorpay Link">Card / UPI / Razorpay Link</option>
                  <option value="International Card (Stripe / Dodo)">International Card (Stripe / Dodo)</option>
                  <option value="30-Day VIP Free Pilot First">30-Day VIP Free Pilot First</option>
                  <option value="GST / Wire Invoice">GST / Wire Invoice</option>
                </select>
              </div>
            </div>

            <div className="flex flex-col gap-2 pt-1">
              <button
                onClick={() => {
                  const billingCycle = isAnnual ? "Annual" : "Monthly";
                  const subject = `[Kavach AI] Activate ${selectedPlan.name} (${selectedPlan.price}${selectedPlan.period || ""}) — ${billingCycle}`;
                  const body = `Hi Raja,\n\nPlease issue my Kavach AI license key / payment link:\n\nPlan: ${selectedPlan.name} (${selectedPlan.price}${selectedPlan.period || ""}, ${billingCycle})\nWork Email: ${buyerEmail || "(fill here)"}\nGitHub Org/User: ${githubOrg || "(fill here)"}\nPreferred Payment: ${paymentMethod}\n\nThanks!`;
                  const gmailUrl = `https://mail.google.com/mail/?view=cm&fs=1&to=team.kavachai@gmail.com&su=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
                  window.open(gmailUrl, "_blank", "noopener,noreferrer");
                }}
                className="w-full py-2.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-xs flex items-center justify-center gap-1.5 transition-all"
              >
                <CreditCard className="w-3.5 h-3.5" />
                <span>Request Instant Payment Link & Key (Gmail)</span>
              </button>
              <a
                href={`mailto:team.kavachai@gmail.com?subject=${encodeURIComponent(`[Kavach AI] Activate ${selectedPlan.name}`)}&body=${encodeURIComponent(`Plan: ${selectedPlan.name}\nEmail: ${buyerEmail}\nGitHub Org: ${githubOrg}\nPayment: ${paymentMethod}`)}`}
                className="w-full py-2 rounded-lg bg-white/[0.04] hover:bg-white/[0.08] border border-white/[0.08] text-zinc-300 text-xs font-medium flex items-center justify-center gap-1.5 transition-all"
              >
                <Mail className="w-3.5 h-3.5" />
                <span>Open Default Mail App</span>
                <ExternalLink className="w-3 h-3 text-zinc-500" />
              </a>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

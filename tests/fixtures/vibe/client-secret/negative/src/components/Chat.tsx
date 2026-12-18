"use client";

export async function ask(q: string) {
  const res = await fetch("/api/chat", { method: "POST", body: JSON.stringify({ q }) });
  return res.json();
}

"use client";
// An organisation id is config, not a credential.
export function Settings() {
  return <p>{process.env.NEXT_PUBLIC_OPENAI_ORGANIZATION_ID}</p>;
}

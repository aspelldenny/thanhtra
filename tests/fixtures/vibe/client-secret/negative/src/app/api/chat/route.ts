import OpenAI from "openai";
import { auth } from "@/lib/auth";

const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

export async function POST(req: Request) {
  const session = await auth();
  if (!session) return new Response("Unauthorized", { status: 401 });
  const { q } = await req.json();
  const r = await client.responses.create({ model: "gpt-5", input: q });
  return Response.json(r.output_text);
}

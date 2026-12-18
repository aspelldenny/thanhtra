import Stripe from "stripe";
import { prisma } from "@/lib/db";

export async function POST(req: Request) {
  const event = new Stripe(process.env.STRIPE_SECRET_KEY!).webhooks.constructEvent(
    await req.text(), req.headers.get("stripe-signature")!, process.env.STRIPE_WEBHOOK_SECRET!);
  await prisma.payment.create({ data: { stripeId: event.id } });
  return new Response("ok");
}

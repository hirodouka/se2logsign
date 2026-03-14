import { NextResponse } from "next/server";

export function health() {
  return NextResponse.json({
    status: "ok",
    service: "se2-backend",
    timestamp: new Date().toISOString()
  });
}

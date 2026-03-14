import { NextRequest, NextResponse } from "next/server";
import { createSupabaseAdminClient, createSupabaseServerClient } from "@/lib/supabase/server";
import { buildRedirect, getUserProfile, parseRole, type Role } from "@/lib/auth-utils";

const INVALID_LOGIN = { error: "Invalid login credentials" };

function isValidEmail(value: string) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}

function isValidMobile(value: string) {
  return /^\d{10}$/.test(value);
}

function isValidPassword(value: string) {
  return value.length >= 6;
}

function normalizePhone(value: string) {
  const digits = value.replace(/\D/g, "");
  if (digits.length !== 10) return null;
  return `+63${digits}`;
}

function extractBearerToken(request: NextRequest) {
  const header = request.headers.get("authorization") ?? "";
  const [scheme, token] = header.split(" ");
  if (scheme?.toLowerCase() !== "bearer") return null;
  return token ?? null;
}

export async function login(request: NextRequest) {
  const grantType = request.nextUrl.searchParams.get("grant_type");
  if (grantType !== "password") {
    return NextResponse.json(
      { error: "Unsupported grant_type" },
      { status: 400 }
    );
  }

  const body = await request.json().catch(() => null);
  if (!body || typeof body !== "object") {
    return NextResponse.json(INVALID_LOGIN, { status: 401 });
  }

  const rawIdentifier = String(
    body.username ?? body.email ?? body.mobile ?? body.identifier ?? ""
  ).trim();
  const identifier = rawIdentifier.toLowerCase();
  const normalizedMobile = rawIdentifier.replace(/\D/g, "");
  const password = String(body.password ?? "");
  const role = parseRole(body.role) ?? undefined;

  const identifierIsEmail = isValidEmail(identifier);
  const identifierIsMobile = isValidMobile(normalizedMobile);
  if (!identifier || !password || (!identifierIsEmail && !identifierIsMobile)) {
    return NextResponse.json(
      {
        error: "invalid_request",
        message: "Invalid login data"
      },
      { status: 400 }
    );
  }

  if (!isValidPassword(password)) {
    return NextResponse.json(
      {
        error: "invalid_request",
        message: "Weak password"
      },
      { status: 400 }
    );
  }

  const { supabase, error } = createSupabaseServerClient();
  if (!supabase) {
    return NextResponse.json(
      { error: "Supabase not configured", message: error },
      { status: 500 }
    );
  }

  const credentials = identifierIsEmail
    ? { email: identifier, password }
    : { phone: `+63${normalizedMobile}`, password };

  const { data, error: signInError } = await supabase.auth.signInWithPassword(
    credentials as Parameters<typeof supabase.auth.signInWithPassword>[0]
  );

  if (signInError || !data.session || !data.user) {
    return NextResponse.json(INVALID_LOGIN, { status: 401 });
  }

  const { profile } = getUserProfile(data.user);

  if (role && profile.role !== role) {
    return NextResponse.json(
      { error: "Invalid role for account" },
      { status: 403 }
    );
  }

  const redirect = buildRedirect(profile.role, profile.status, true);

  return NextResponse.json({
    access_token: data.session.access_token,
    refresh_token: data.session.refresh_token,
    token_type: data.session.token_type ?? "Bearer",
    expires_in: data.session.expires_in ?? 3600,
    redirect_to: redirect.redirectTo,
    reason: redirect.reason,
    user: {
      id: profile.id,
      role: profile.role,
      status: profile.status
    }
  });
}

export async function signup(request: NextRequest) {
  const body = await request.json().catch(() => null);
  if (!body || typeof body !== "object") {
    return NextResponse.json(
      { error: "invalid_request", message: "Invalid signup data" },
      { status: 400 }
    );
  }

  const email = String(body.email ?? "").trim().toLowerCase();
  const phoneRaw = String(body.phone ?? "").trim();
  const password = String(body.password ?? "");
  const role = (parseRole(body.role) ?? "CUSTOMER") as Role;
  const fullName = String(body.full_name ?? "").trim();
  const birthDate = String(body.birth_date ?? "").trim();

  if (!password || password.length < 6) {
    return NextResponse.json(
      { error: "invalid_request", message: "Weak password" },
      { status: 400 }
    );
  }

  const normalizedPhone = phoneRaw ? normalizePhone(phoneRaw) : null;
  const useEmail = email && isValidEmail(email);

  if (!useEmail && !normalizedPhone) {
    return NextResponse.json(
      { error: "invalid_request", message: "Email or phone is required" },
      { status: 400 }
    );
  }

  const { supabase, error } = createSupabaseServerClient();
  if (!supabase) {
    return NextResponse.json(
      { error: "Supabase not configured", message: error },
      { status: 500 }
    );
  }

  const status =
    role === "DRIVER" || role === "OPERATOR" ? "PENDING_APPROVAL" : "ACTIVE";

  const { data, error: signUpError } = await supabase.auth.signUp({
    ...(useEmail ? { email } : { phone: normalizedPhone as string }),
    password,
    options: {
      data: {
        role,
        status,
        has_profile: false,
        driver_status: role === "DRIVER" ? "OFFLINE" : undefined,
        full_name: fullName || undefined,
        birth_date: birthDate || undefined,
        phone: normalizedPhone ?? undefined,
        email: useEmail ? email : undefined
      }
    }
  });

  if (signUpError || !data.user) {
    return NextResponse.json(
      { error: "signup_failed", message: signUpError?.message ?? "Signup failed" },
      { status: 400 }
    );
  }

  return NextResponse.json({
    user_id: data.user.id,
    email: data.user.email ?? null,
    phone: data.user.phone ?? normalizedPhone ?? null,
    role,
    status
  });
}

export async function profile(request: NextRequest) {
  try {
    const token = extractBearerToken(request);
    if (!token) {
      return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
    }

    const { supabase, error } = createSupabaseServerClient();
    if (!supabase) {
      return NextResponse.json(
        { error: "Supabase not configured", message: error },
        { status: 500 }
      );
    }

    const { data, error: userError } = await supabase.auth.getUser(token);
    if (userError || !data.user) {
      return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
    }

    const requiredRole = request.headers.get("x-required-role");
    const { profile: profileData, hasProfile } = getUserProfile(data.user);

    if (requiredRole && profileData.role !== requiredRole.toUpperCase()) {
      return NextResponse.json({ error: "Access Denied" }, { status: 403 });
    }

    const redirect = buildRedirect(profileData.role, profileData.status, hasProfile);

    if (!hasProfile) {
      return NextResponse.json(
        {
          error: "Profile not found",
          role: profileData.role,
          status: profileData.status,
          redirect_to: redirect.redirectTo,
          reason: redirect.reason
        },
        { status: 404 }
      );
    }

    return NextResponse.json({
      profile: profileData,
      redirect_to: redirect.redirectTo,
      reason: redirect.reason
    });
  } catch (error) {
    return NextResponse.json(
      { error: "Internal Server Error" },
      { status: 500 }
    );
  }
}

export async function logout(request: NextRequest) {
  try {
    const token = extractBearerToken(request);
    if (!token) {
      return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
    }

    const { supabase, error } = createSupabaseServerClient();
    if (!supabase) {
      return NextResponse.json(
        { error: "Supabase not configured", message: error },
        { status: 500 }
      );
    }

    const { data, error: userError } = await supabase.auth.getUser(token);
    if (userError || !data.user) {
      return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
    }

    const adminClient = createSupabaseAdminClient();
    if (adminClient.supabase) {
      // Revoke refresh tokens for this session if service role key is available.
      await adminClient.supabase.auth.admin.signOut(token);
    }

    return NextResponse.json({
      success: true,
      message: "Logged out"
    });
  } catch (error) {
    return NextResponse.json(
      { error: "Internal Server Error" },
      { status: 500 }
    );
  }
}

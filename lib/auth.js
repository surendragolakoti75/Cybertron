
import { SignJWT, jwtVerify } from "jose";
import { cookies } from "next/headers";

function getSecret() {
  const jwtSecret = process.env.JWT_SECRET;
  if (!jwtSecret) {
    throw new Error("JWT_SECRET is missing from environment variables");
  }
  return new TextEncoder().encode(jwtSecret);
}

// Sign JWT token
export async function signToken(payload) {
  return await new SignJWT(payload)
    .setProtectedHeader({ alg: "HS256" })
    .setIssuedAt()
    .setExpirationTime("7d")
    .sign(getSecret());
}

// Verify JWT token
export async function verifyToken(token) {
  try {
    const { payload } = await jwtVerify(token, getSecret());
    return payload;
  } catch {
    return null;
  }
}

// Get current session
export async function getSession() {
  const cookieStore = await cookies();
  const token = cookieStore.get("cybetron_token")?.value;

  if (!token) return null;

  return await verifyToken(token);
}

// Role-based access control
export function hasRole(session, ...roles) {
  if (!session) return false;

  return roles.includes(session.role);
}

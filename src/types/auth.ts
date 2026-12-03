export interface ClientIpInfo {
  ip: string;
  version: 'IPv4' | 'IPv6' | 'غير معروف';
  isPrivateOrLoopback: boolean;
  proxyChain: string[];
  socketIp: string;
  headersDetected: {
    xForwardedFor: boolean;
    xRealIp: boolean;
    cfConnectingIp: boolean;
  };
  protocol: string;
  userAgentSummary: string;
  checkedAt: string;
}

export interface SecurityStatus {
  hasRegisteredUsers: boolean;
  registeredUsersCount: number;
  rateLimit: {
    isLocked: boolean;
    retryAfterSeconds: number;
    remainingAttempts: number;
    maxAttempts: number;
  };
}

export interface AuthUser {
  id: string;
  name: string;
  email: string;
  createdAt: string;
  createdIp: string;
}

export interface SessionInfo {
  jtiPrefix: string;
  loginIp: string;
  currentIp: string;
  ipMatches: boolean;
  issuedAt: string;
  expiresAt: string;
}

export interface AuditEvent {
  id: string;
  type: 'register' | 'login_success' | 'login_failed' | 'rate_limited' | 'logout';
  label: string;
  ip: string;
  userAgentSummary: string;
  timestamp: string;
}

export interface AuthResponse {
  token: string;
  user: AuthUser;
  session: SessionInfo;
  auditLog: AuditEvent[];
}

import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { AuthProvider } from "@/hooks/useAuth";
import { LoginPage } from "@/pages/LoginPage";
import { SeverityBadge, ClassificationBadge } from "@/components/ui";

describe("CyberSage AI Frontend Components & Auth", () => {
  beforeEach(() => {
    localStorage.clear();
    vi.restoreAllMocks();
  });

  it("renders SeverityBadge and ClassificationBadge with accurate labels", () => {
    render(
      <div>
        <SeverityBadge severity="critical" />
        <ClassificationBadge classification="confirmed_evidence" />
        <ClassificationBadge classification="hypothesis" />
      </div>
    );
    expect(screen.getByText("critical")).toBeInTheDocument();
    expect(screen.getByText("Confirmed Evidence")).toBeInTheDocument();
    expect(screen.getByText("Hypothesis")).toBeInTheDocument();
  });

  it("validates short passwords during registration on LoginPage", async () => {
    render(
      <MemoryRouter>
        <AuthProvider>
          <LoginPage />
        </AuthProvider>
      </MemoryRouter>
    );

    fireEvent.click(screen.getByText("Create Analyst Account"));
    const pwInput = document.querySelector('input[type="password"]') as HTMLInputElement;
    fireEvent.change(pwInput, { target: { value: "short" } });
    fireEvent.change(screen.getByPlaceholderText("Alex Rivera"), { target: { value: "Test Analyst" } });
    fireEvent.submit(pwInput.closest("form")!);

    expect(await screen.findByText("Password must be at least 8 characters.")).toBeInTheDocument();
  });

  it("calls /api/auth/login when submitting valid credentials", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: true,
      json: async () => ({
        access_token: "jwt-token-123",
        user: {
          id: "u1",
          organization_id: "org1",
          email: "admin@cybersage.local",
          full_name: "SOC Admin",
          role: "administrator",
          is_active: true,
          created_at: "2026-12-16T00:00:00Z",
        },
      }),
    } as Response);

    render(
      <MemoryRouter>
        <AuthProvider>
          <LoginPage />
        </AuthProvider>
      </MemoryRouter>
    );

    fireEvent.click(screen.getByText("Sign In to SOC Console"));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    expect(fetchMock.mock.calls[0][0]).toBe("/api/auth/login");
  });
});

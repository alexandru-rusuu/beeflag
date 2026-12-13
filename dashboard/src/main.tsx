import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Route, Routes } from "react-router";
import { Layout } from "./components/Layout";
import "./index.css";
import { RangeProvider } from "./lib/range";
import { StreamProvider } from "./lib/stream";
import { AttackerDetailPage } from "./pages/AttackerDetail";
import { AttackersPage } from "./pages/Attackers";
import { CommandsPage } from "./pages/Commands";
import { CredentialsPage } from "./pages/Credentials";
import { HttpPage } from "./pages/Http";
import { SamplesPage } from "./pages/Samples";
import { LivePage } from "./pages/Live";
import { NotFoundPage } from "./pages/NotFound";
import { OverviewPage } from "./pages/Overview";
import { SessionDetailPage } from "./pages/SessionDetail";
import { SessionsPage } from "./pages/Sessions";

const queryClient = new QueryClient({
  defaultOptions: { queries: { staleTime: 10_000, retry: 1, refetchOnWindowFocus: false } },
});

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <RangeProvider>
        <StreamProvider>
          <BrowserRouter basename={import.meta.env.BASE_URL}>
            <Layout>
              <Routes>
                <Route path="/" element={<OverviewPage />} />
                <Route path="/live" element={<LivePage />} />
                <Route path="/sessions" element={<SessionsPage />} />
                <Route path="/sessions/:id" element={<SessionDetailPage />} />
                <Route path="/credentials" element={<CredentialsPage />} />
                <Route path="/commands" element={<CommandsPage />} />
                <Route path="/http" element={<HttpPage />} />
                <Route path="/files" element={<SamplesPage />} />
                <Route path="/attackers" element={<AttackersPage />} />
                <Route path="/attackers/:ip" element={<AttackerDetailPage />} />
                <Route path="*" element={<NotFoundPage />} />
              </Routes>
            </Layout>
          </BrowserRouter>
        </StreamProvider>
      </RangeProvider>
    </QueryClientProvider>
  </StrictMode>,
);

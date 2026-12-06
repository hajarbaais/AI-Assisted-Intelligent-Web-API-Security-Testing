import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Link, Route, Routes } from "react-router-dom";
import EngagementsPage from "./pages/EngagementsPage";
import EngagementPage from "./pages/EngagementPage";
import "./styles.css";

function App() {
  return (
    <BrowserRouter>
      <header className="topbar">
        <Link to="/" className="brand">
          WARDEN
        </Link>
        <span className="tagline">AI-Assisted Web &amp; API Security Testing - authorized targets only</span>
      </header>
      <main className="container">
        <Routes>
          <Route path="/" element={<EngagementsPage />} />
          <Route path="/engagements/:id" element={<EngagementPage />} />
        </Routes>
      </main>
    </BrowserRouter>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);

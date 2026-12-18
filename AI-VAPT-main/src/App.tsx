import { Suspense } from "react";
import { useRoutes, Routes, Route } from "react-router-dom";
import Home from "./components/home";

// tempo-routes is only present in the Tempo dev environment
// eslint-disable-next-line @typescript-eslint/no-explicit-any
let tempoRoutes: any = null;
try {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  tempoRoutes = require("tempo-routes").default ?? require("tempo-routes");
} catch {
  // Not running inside Tempo
}

function App() {
  const isTempoEnv =
    (import.meta as ImportMeta & { env: Record<string, string> }).env
      ?.VITE_TEMPO === "true";

  // eslint-disable-next-line react-hooks/rules-of-hooks
  const tempoElement = isTempoEnv ? useRoutes(tempoRoutes) : null;

  return (
    <Suspense fallback={<p>Loading...</p>}>
      <>
        <Routes>
          <Route path="/" element={<Home />} />
        </Routes>
        {tempoElement}
      </>
    </Suspense>
  );
}

export default App;

import { useCallback, useEffect, useState } from "react";
import ConnectPage from "./ConnectPage";
import Dashboard from "./Dashboard";
import { api } from "./api";
import { scrollToTarget, useSmoothScroll } from "./motion";

// CloudSentry frontend. All data comes from the local CloudSentry API (/api),
// which scans AWS read-only using a named local AWS profile. There is no mock
// or sample data in the UI. When the backend runs with --demo, AWS itself is
// simulated, and a banner says so on every page.
export default function App() {
  const [view, setView] = useState(null); // { account, scan }
  const [demo, setDemo] = useState(false);
  const open = useCallback((account, scan) => setView({ account, scan }), []);

  useSmoothScroll();
  useEffect(() => { scrollToTarget(0, { immediate: true }); }, [view]);
  useEffect(() => { api.health().then(h => setDemo(h.demo === true)).catch(() => {}); }, []);

  return (
    <>
      {demo && (
        <p className="demo-banner" role="status">
          <b>Demo mode</b> · simulated AWS accounts. No real AWS account is contacted, and all results are sample data.
        </p>
      )}
      {view
        ? <Dashboard key={view.scan.id} account={view.account} scan={view.scan} onBack={() => setView(null)} />
        : <ConnectPage onOpenScan={open} />}
    </>
  );
}

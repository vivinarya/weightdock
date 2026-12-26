import { BrowserRouter, Route, Routes } from "react-router-dom";
import { Layout } from "@/components/Layout";
import { ComparePage } from "@/pages/ComparePage";
import { HistoryPage } from "@/pages/HistoryPage";
import { LiveRunPage } from "@/pages/LiveRunPage";
import { NewScanPage } from "@/pages/NewScanPage";
import { OverviewPage } from "@/pages/OverviewPage";
import { ReportPage } from "@/pages/ReportPage";

export function App() {
  return (
    <BrowserRouter>
      <Layout>
        <Routes>
          <Route path="/" element={<OverviewPage />} />
          <Route path="/scan" element={<NewScanPage />} />
          <Route path="/runs/:jobId" element={<LiveRunPage />} />
          <Route path="/reports/:name" element={<ReportPage />} />
          <Route path="/history" element={<HistoryPage />} />
          <Route path="/compare" element={<ComparePage />} />
        </Routes>
      </Layout>
    </BrowserRouter>
  );
}

export default App;

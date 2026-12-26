import { BrowserRouter, Route, Routes } from 'react-router-dom';
import { Benchmark } from './pages/Benchmark';
import { ErpStudentHome } from './pages/ErpStudentHome';
import { ExamConsent } from './pages/ExamConsent';
import { ExamWorkspace } from './pages/ExamWorkspace';
import { PreExamCheck } from './pages/PreExamCheck';
import { ProfessorExamSetup } from './pages/ProfessorExamSetup';
import { ProfessorTriage } from './pages/ProfessorTriage';
import { StudentAppealView } from './pages/StudentAppealView';

/**
 * Frozen route shells (owned by Yug).
 * Individual page files live inside Karan's and Samiya's write-allowed paths.
 */
export function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<ErpStudentHome />} />
        <Route path="/exam/:examId/consent" element={<ExamConsent />} />
        <Route path="/exam/:examId/preflight" element={<PreExamCheck />} />
        <Route path="/exam/:attemptId" element={<ExamWorkspace />} />
        <Route path="/exam/:attemptId/appeal" element={<StudentAppealView />} />
        <Route path="/professor/exams/new" element={<ProfessorExamSetup />} />
        <Route path="/professor/exams/:examId/triage" element={<ProfessorTriage />} />
        <Route path="/benchmark" element={<Benchmark />} />
      </Routes>
    </BrowserRouter>
  );
}

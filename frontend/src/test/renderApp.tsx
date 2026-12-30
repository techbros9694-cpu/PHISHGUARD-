import { render } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { AppRoutes } from '../App';
import { ScanHistoryProvider } from '../context/ScanHistoryContext';

export function renderApp(initialPath = '/') {
  return render(
    <MemoryRouter initialEntries={[initialPath]}>
      <ScanHistoryProvider>
        <AppRoutes />
      </ScanHistoryProvider>
    </MemoryRouter>,
  );
}

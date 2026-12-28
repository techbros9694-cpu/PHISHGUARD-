import { ScanSearch } from 'lucide-react';
import { ComingSoonPage } from '../components/ComingSoonPage';

export function DeepScanPage() {
  return (
    <ComingSoonPage
      eyebrow="Analyze"
      title="Deep Scan"
      description="Deep Scan will guide you through a broader security review across multiple checks."
      icon={<ScanSearch size={26} />}
      planned={[
        {
          title: 'One combined report',
          description:
            'Run URL, file, and app checks together and review the results in a single place.',
        },
        {
          title: 'Clearer evidence summaries',
          description:
            'Group related indicators so it is easier to understand what was found and why it matters.',
        },
        {
          title: 'Optional deeper checks',
          description:
            'Add safe, explicit network lookups only when those backend providers are available.',
        },
      ]}
    />
  );
}

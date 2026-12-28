import { FileUp, Upload } from 'lucide-react';
import { ComingSoonPage } from '../components/ComingSoonPage';

export function FileScannerPage() {
  return (
    <ComingSoonPage
      eyebrow="Analyze"
      title="File Scanner"
      description="File Scanner will let you upload a file to check its metadata, fingerprint, and security indicators."
      icon={<FileUp size={26} />}
      planned={[
        {
          title: 'Drag-and-drop upload',
          description:
            'Drop a file into the browser and submit it safely with clear size and type limits.',
        },
        {
          title: 'File fingerprinting',
          description:
            'Calculate a SHA-256 hash so the file can be identified without opening it.',
        },
        {
          title: 'Explainable file findings',
          description:
            'Review metadata and any supported detection results in the same plain-language report style.',
        },
      ]}
    >
      <div className="dropzone-preview" aria-disabled="true" aria-label="File upload preview, coming soon">
        <div className="dropzone-preview__icon" aria-hidden="true">
          <Upload size={24} />
        </div>
        <strong>Drag-and-drop upload is coming soon</strong>
        <p>This area is a preview only. No files can be uploaded, stored, or analyzed yet.</p>
        <button type="button" className="button button--secondary" disabled>
          Choose a file
        </button>
      </div>
    </ComingSoonPage>
  );
}

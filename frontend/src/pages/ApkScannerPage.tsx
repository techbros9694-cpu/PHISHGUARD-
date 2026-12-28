import { Smartphone, Upload } from 'lucide-react';
import { ComingSoonPage } from '../components/ComingSoonPage';

export function ApkScannerPage() {
  return (
    <ComingSoonPage
      eyebrow="Analyze"
      title="Android APK Scanner"
      description="Android APK Scanner will inspect app packages before you install them."
      icon={<Smartphone size={26} />}
      planned={[
        {
          title: 'App package inspection',
          description:
            'Upload an .apk file to read its manifest metadata and declared permissions.',
        },
        {
          title: 'Risk-focused permission review',
          description:
            'Highlight sensitive permission combinations and explain what each permission allows.',
        },
        {
          title: 'Simple install guidance',
          description:
            'Present findings with recommended actions in plain language, not raw technical output.',
        },
      ]}
    >
      <div className="dropzone-preview" aria-disabled="true" aria-label="APK upload preview, coming soon">
        <div className="dropzone-preview__icon" aria-hidden="true">
          <Upload size={24} />
        </div>
        <strong>APK upload is coming soon</strong>
        <p>This area is a preview only. No apps can be uploaded or analyzed yet.</p>
        <button type="button" className="button button--secondary" disabled>
          Choose an APK
        </button>
      </div>
    </ComingSoonPage>
  );
}

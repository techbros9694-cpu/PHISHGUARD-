import { Info } from 'lucide-react';

export function Disclaimer({ text }: { text: string }) {
  return (
    <div className="disclaimer" role="note">
      <Info size={18} aria-hidden="true" />
      <div>
        <strong>About this assessment</strong>
        <p>{text}</p>
      </div>
    </div>
  );
}

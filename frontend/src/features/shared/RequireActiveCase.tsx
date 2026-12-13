import { EmptyState } from '../../components/StateNotice';
import { ManuscriptButton } from '../../design-system/FormControls';
import { useActiveCase } from '../../hooks';
import type { NavSectionId } from '../../types/identity';

export function RequireActiveCase({
  featureName,
  onNavigate,
}: {
  featureName: string;
  onNavigate: (page: NavSectionId) => void;
}) {
  const { cases } = useActiveCase();
  return (
    <EmptyState
      title={`Select an Active Case for ${featureName}`}
      description={
        cases.length > 0
          ? 'ANVIKSHA enforces strict case-boundary isolation. Choose an authorized case from the header selector or inspect cases before running queries or opening evidence.'
          : 'You currently have no authorized cases available (or none created yet). Open Cases to review case memberships or create a new case if permitted by your role.'
      }
      action={
        <ManuscriptButton onClick={() => onNavigate('cases')}>
          Go to Cases
        </ManuscriptButton>
      }
    />
  );
}

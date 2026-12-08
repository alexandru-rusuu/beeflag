import { Link } from "react-router";
import { Empty } from "../components/ui";

export function NotFoundPage() {
  return (
    <Empty className="mt-10">
      <div>
        <div className="text-lg font-semibold text-ink">Nothing here</div>
        <Link to="/" className="mt-2 inline-block text-honey-ink hover:underline">Back to the overview</Link>
      </div>
    </Empty>
  );
}

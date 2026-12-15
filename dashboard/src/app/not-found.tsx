import Link from "next/link";

export default function NotFound() {
  return (
    <main className="mx-auto mt-24 max-w-md px-4 text-center">
      <h1 className="text-lg font-semibold text-ink">Page not found</h1>
      <p className="mt-2 text-sm text-ink-2">The page you asked for does not exist in the operator console.</p>
      <Link href="/" className="mt-4 inline-block text-sm text-link underline decoration-1 underline-offset-2 hover:decoration-2">
        Back to the overview
      </Link>
    </main>
  );
}

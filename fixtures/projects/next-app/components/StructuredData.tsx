import { join, pack } from '../lib/jsonld';

export function StructuredData({ product, extra }: { product: object; extra: string }) {
  return (
    <div>
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: pack(product) }} />
      <div dangerouslySetInnerHTML={{ __html: join(extra) }} /> {/* expect: sec/xss */}
    </div>
  );
}

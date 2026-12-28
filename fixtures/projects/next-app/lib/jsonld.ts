export const pack = (...items: object[]) =>
  JSON.stringify({ '@context': 'https://schema.org', '@graph': items }).replace(/</g, '\\u003c');

export const join = (...items: string[]) => items.join('');

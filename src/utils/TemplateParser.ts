import logger from './LogMachine.js';

import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

const HEAD_AND_FEET = {
  SUBJECT: {
    HEADER: '--------- SUBJECT-TEMPLATE ---------',
    FOOTER: '--------- END-SUBJECT-TEMPLATE ---------',
  },
  HTML: {
    HEADER: '--------- HTML-TEMPLATE ---------',
    FOOTER: '--------- END-HTML-TEMPLATE ---------',
  },
  TEXT: {
    HEADER: '--------- TEXT-TEMPLATE ---------',
    FOOTER: '--------- END-TEXT-TEMPLATE ---------',
  },
};

const MUSTACHES = {
  VALUE: `{{\\s?KEY_SENTINEL\\s?}}`,
  SECTION: `{{#KEY_SENTINEL}}([\\s\\S]*?){{/KEY_SENTINEL}}`,
  INVERTED_SECTION: `{{\\^KEY_SENTINEL}}([\\s\\S]*?){{/KEY_SENTINEL}}`,
};

/**
 * Parses template files for emails, replacing placeholders with dynamic content.
 */
export default async function parseTemplate(
  templateSlug: string,
  placeholders: Record<string, string | boolean>,
): Promise<{
  subject?: string;
  html?: string;
  text?: string;
}> {
  const template = await readFile(
    join(process.cwd(), 'templates', `${templateSlug}.template`),
    'utf-8',
  );

  if (
    !template.includes(HEAD_AND_FEET.HTML.HEADER) ||
    !template.includes(HEAD_AND_FEET.HTML.FOOTER)
  ) {
    logger.warn(`HTML template section missing in ${templateSlug}`);
  }
  if (
    !template.includes(HEAD_AND_FEET.TEXT.HEADER) ||
    !template.includes(HEAD_AND_FEET.TEXT.FOOTER)
  ) {
    logger.warn(`Text template section missing in ${templateSlug}`);
  }

  const htmlStart =
    template.indexOf(HEAD_AND_FEET.HTML.HEADER) +
    HEAD_AND_FEET.HTML.HEADER.length;
  const htmlEnd = template.indexOf(HEAD_AND_FEET.HTML.FOOTER);
  const textStart =
    template.indexOf(HEAD_AND_FEET.TEXT.HEADER) +
    HEAD_AND_FEET.TEXT.HEADER.length;
  const textEnd = template.indexOf(HEAD_AND_FEET.TEXT.FOOTER);
  const subjectStart =
    template.indexOf(HEAD_AND_FEET.SUBJECT.HEADER) +
    HEAD_AND_FEET.SUBJECT.HEADER.length;
  const subjectEnd = template.indexOf(HEAD_AND_FEET.SUBJECT.FOOTER);

  let html = template.slice(htmlStart, htmlEnd).trim();
  let text = template.slice(textStart, textEnd).trim();
  let subject = template.slice(subjectStart, subjectEnd).trim();

  // Replace Mustache-style simple placeholders with actual values
  for (const [key, value] of Object.entries(placeholders)) {
    const regex = new RegExp(MUSTACHES.VALUE.replace('KEY_SENTINEL', key), 'g');
    if (typeof value === 'boolean' && regex.test(html + text + subject))
      logger.warn(`Replacing boolean placeholder "${key}" with string value`);
    html = html.replace(regex, () => String(value));
    text = text.replace(regex, () => String(value));
    subject = subject.replace(regex, () => String(value));
  }

  // Replace Mustache-style conditional sections with actual values
  for (const [key, value] of Object.entries(placeholders)) {
    const sectionRegex = new RegExp(
      MUSTACHES.SECTION.replace(/KEY_SENTINEL/g, key),
      'g',
    );
    html = html.replace(sectionRegex, (_m, content) => (value ? content : ''));
    text = text.replace(sectionRegex, (_m, content) => (value ? content : ''));
    subject = subject.replace(sectionRegex, (_m, content) =>
      value ? content : '',
    );

    const invertedSectionRegex = new RegExp(
      MUSTACHES.INVERTED_SECTION.replace(/KEY_SENTINEL/g, key),
      'g',
    );
    html = html.replace(invertedSectionRegex, (_m, content) =>
      value ? '' : content,
    );
    text = text.replace(invertedSectionRegex, (_m, content) =>
      value ? '' : content,
    );
    subject = subject.replace(invertedSectionRegex, (_m, content) =>
      value ? '' : content,
    );
  }

  // Unreplaced templates in HTML, text, and subject sections
  if (
    new RegExp(MUSTACHES.VALUE.replace('KEY_SENTINEL', '\\w+')).test(html) ||
    new RegExp(MUSTACHES.SECTION.replace('KEY_SENTINEL', '\\w+')).test(html) ||
    new RegExp(MUSTACHES.INVERTED_SECTION.replace('KEY_SENTINEL', '\\w+')).test(
      html,
    )
  ) {
    logger.warn(
      `Unreplaced placeholders/sections found in HTML template for ${templateSlug}`,
    );
  }
  if (
    new RegExp(MUSTACHES.VALUE.replace('KEY_SENTINEL', '\\w+')).test(text) ||
    new RegExp(MUSTACHES.SECTION.replace('KEY_SENTINEL', '\\w+')).test(text) ||
    new RegExp(MUSTACHES.INVERTED_SECTION.replace('KEY_SENTINEL', '\\w+')).test(
      text,
    )
  ) {
    logger.warn(
      `Unreplaced placeholders/sections found in text template for ${templateSlug}`,
    );
  }
  if (
    new RegExp(MUSTACHES.VALUE.replace('KEY_SENTINEL', '\\w+')).test(subject) ||
    new RegExp(MUSTACHES.SECTION.replace('KEY_SENTINEL', '\\w+')).test(
      subject,
    ) ||
    new RegExp(MUSTACHES.INVERTED_SECTION.replace('KEY_SENTINEL', '\\w+')).test(
      subject,
    )
  ) {
    logger.warn(
      `Unreplaced placeholders/sections found in subject template for ${templateSlug}`,
    );
  }

  return { subject, html, text };
}

/** Compile-time contracts for complete locale dictionaries. */
export type Messages = Record<string, string>;
export type MessageModule<T extends Messages> = { en: T; fr: { [K in keyof T]: string } };
export type RtlMessageModule<T extends Messages> = MessageModule<T> & { ar: { [K in keyof T]: string } };

export function defineMessages<T extends Messages>(mod: MessageModule<T>): MessageModule<T> { return mod; }

/** A missing Arabic key or an extra stale key is a TypeScript build error. */
export function defineMessagesRtl<T extends Messages>(mod: RtlMessageModule<T>): RtlMessageModule<T> { return mod; }

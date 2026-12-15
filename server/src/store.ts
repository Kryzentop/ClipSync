import { randomBytes, randomUUID } from "node:crypto";
import { mkdir, readFile, rename, unlink, writeFile } from "node:fs/promises";
import path from "node:path";

export interface EncryptedClip {
  id: string;
  ciphertext: string;
  iv: string;
  tag: string;
  salt: string;
  language: string;
  pinned: boolean;
  device: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateClipInput {
  ciphertext: string;
  iv: string;
  tag: string;
  salt: string;
  language: string;
  pinned: boolean;
  device: string;
}

export interface UpdateClipInput {
  pinned?: boolean;
  language?: string;
  device?: string;
  ciphertext?: string;
  iv?: string;
  tag?: string;
  salt?: string;
}

interface StoreFileSchema {
  version: 1;
  clips: EncryptedClip[];
}

export class ClipStore {
  private readonly filePath: string;
  private clips: EncryptedClip[] = [];
  private loaded = false;
  private writeQueue: Promise<void> = Promise.resolve();

  constructor(filePath: string) {
    this.filePath = path.resolve(filePath);
  }

  public get storagePath(): string {
    return this.filePath;
  }

  public async init(): Promise<void> {
    if (this.loaded) {
      return;
    }

    await mkdir(path.dirname(this.filePath), { recursive: true, mode: 0o700 });

    try {
      const raw = await readFile(this.filePath, "utf8");
      const parsed = JSON.parse(raw) as Partial<StoreFileSchema>;
      if (Array.isArray(parsed.clips)) {
        this.clips = parsed.clips.filter(isValidStoredClip);
      } else {
        this.clips = [];
      }
    } catch (error: unknown) {
      if ((error as NodeJS.ErrnoException)?.code === "ENOENT") {
        this.clips = [];
        await this.persistAtomic();
      } else {
        throw error;
      }
    }

    this.loaded = true;
  }

  public async list(filters?: {
    language?: string;
    pinned?: boolean;
    limit?: number;
  }): Promise<EncryptedClip[]> {
    await this.ensureLoaded();

    let result = [...this.clips];

    if (filters?.language) {
      const normalized = filters.language.toLowerCase();
      result = result.filter((clip) => clip.language.toLowerCase() === normalized);
    }

    if (typeof filters?.pinned === "boolean") {
      result = result.filter((clip) => clip.pinned === filters.pinned);
    }

    result.sort((a, b) => {
      if (a.pinned !== b.pinned) {
        return a.pinned ? -1 : 1;
      }
      return b.createdAt.localeCompare(a.createdAt);
    });

    if (filters?.limit && filters.limit > 0) {
      result = result.slice(0, filters.limit);
    }

    return result.map((clip) => ({ ...clip }));
  }

  public async get(id: string): Promise<EncryptedClip | undefined> {
    await this.ensureLoaded();
    const found = this.clips.find((clip) => clip.id === id);
    return found ? { ...found } : undefined;
  }

  public async count(): Promise<number> {
    await this.ensureLoaded();
    return this.clips.length;
  }

  public async create(input: CreateClipInput): Promise<EncryptedClip> {
    await this.ensureLoaded();

    const now = new Date().toISOString();
    const clip: EncryptedClip = {
      id: randomUUID(),
      ciphertext: input.ciphertext,
      iv: input.iv,
      tag: input.tag,
      salt: input.salt,
      language: input.language,
      pinned: input.pinned,
      device: input.device,
      createdAt: now,
      updatedAt: now,
    };

    this.clips.push(clip);
    await this.enqueuePersist();
    return { ...clip };
  }

  public async update(id: string, patch: UpdateClipInput): Promise<EncryptedClip | undefined> {
    await this.ensureLoaded();

    const index = this.clips.findIndex((clip) => clip.id === id);
    if (index === -1) {
      return undefined;
    }

    const existing = this.clips[index]!;
    const updated: EncryptedClip = {
      ...existing,
      pinned: patch.pinned !== undefined ? patch.pinned : existing.pinned,
      language: patch.language !== undefined ? patch.language : existing.language,
      device: patch.device !== undefined ? patch.device : existing.device,
      ciphertext: patch.ciphertext !== undefined ? patch.ciphertext : existing.ciphertext,
      iv: patch.iv !== undefined ? patch.iv : existing.iv,
      tag: patch.tag !== undefined ? patch.tag : existing.tag,
      salt: patch.salt !== undefined ? patch.salt : existing.salt,
      updatedAt: new Date().toISOString(),
    };

    this.clips[index] = updated;
    await this.enqueuePersist();
    return { ...updated };
  }

  public async delete(id: string): Promise<boolean> {
    await this.ensureLoaded();

    const before = this.clips.length;
    this.clips = this.clips.filter((clip) => clip.id !== id);
    if (this.clips.length === before) {
      return false;
    }

    await this.enqueuePersist();
    return true;
  }

  private async ensureLoaded(): Promise<void> {
    if (!this.loaded) {
      await this.init();
    }
  }

  private enqueuePersist(): Promise<void> {
    const next = this.writeQueue.then(() => this.persistAtomic());
    this.writeQueue = next.catch(() => {});
    return next;
  }

  private async persistAtomic(): Promise<void> {
    const dir = path.dirname(this.filePath);
    await mkdir(dir, { recursive: true, mode: 0o700 });

    const payload: StoreFileSchema = {
      version: 1,
      clips: this.clips,
    };

    const tmpPath = `${this.filePath}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
    const serialized = `${JSON.stringify(payload, null, 2)}\n`;

    try {
      await writeFile(tmpPath, serialized, { encoding: "utf8", mode: 0o600 });
      await rename(tmpPath, this.filePath);
    } catch (error) {
      await unlink(tmpPath).catch(() => {});
      throw error;
    }
  }
}

function isValidStoredClip(candidate: unknown): candidate is EncryptedClip {
  if (!candidate || typeof candidate !== "object") {
    return false;
  }
  const c = candidate as Record<string, unknown>;
  return (
    typeof c.id === "string" &&
    typeof c.ciphertext === "string" &&
    typeof c.iv === "string" &&
    typeof c.tag === "string" &&
    typeof c.salt === "string" &&
    typeof c.language === "string" &&
    typeof c.pinned === "boolean" &&
    typeof c.device === "string" &&
    typeof c.createdAt === "string" &&
    typeof c.updatedAt === "string"
  );
}

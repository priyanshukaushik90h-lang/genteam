import 'dotenv/config';
import express, { type Request, type Response, type NextFunction } from 'express';
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import multer from 'multer';
import { fileURLToPath } from 'url';
import { z } from 'zod';
import { asc, desc, eq, sql } from 'drizzle-orm';
import { db } from './src/db/index.ts';
import {
  activityLogs,
  clients,
  contactMessages,
  profiles,
  projectInquiries,
  projects,
  services,
  testimonials,
  websiteSettings,
} from './src/db/schema.ts';
import { ensureDatabaseSeeded } from './src/db/seed.ts';
import {
  requireAdmin,
  requireAuth,
  requireSuperAdmin,
  syncUserProfile,
  type AuthRequest,
} from './src/middleware/auth.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const isProduction = process.env['NODE_ENV'] === 'production';
const PORT = Number(process.env['PORT'] || 3000);

const UPLOADS_DIR = path.resolve(__dirname, 'uploads');
if (!fs.existsSync(UPLOADS_DIR)) {
  fs.mkdirSync(UPLOADS_DIR, { recursive: true });
}

const INQUIRY_STATUSES = [
  'New',
  'Contacted',
  'Discussion',
  'Proposal Sent',
  'In Progress',
  'Completed',
  'Rejected',
] as const;

const PORTFOLIO_GROUPS = ['websites', 'software', 'ai-solutions'] as const;
const ADMIN_ROLES = ['super_admin', 'admin', 'editor', 'viewer'] as const;

function sanitizeSlug(raw: string): string {
  return raw
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 120);
}

function isSafeUrl(raw: string): boolean {
  if (!raw) return true;
  if (raw.startsWith('/')) {
    return !raw.startsWith('//');
  }
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

const safeUrlSchema = z
  .string()
  .trim()
  .max(500)
  .refine(isSafeUrl, 'URL must use http://, https://, or a relative path starting with /.');

function parseIdParam(raw: string | string[] | undefined): number | null {
  const val = Array.isArray(raw) ? raw[0] : raw;
  if (!val) return null;
  const num = Number(val);
  if (!Number.isInteger(num) || num <= 0) return null;
  return num;
}

async function logActivity(params: {
  actorUid?: string;
  actorEmail?: string;
  action: string;
  entityType: string;
  entityId?: string;
  details: string;
}) {
  try {
    await db.insert(activityLogs).values({
      actorUid: params.actorUid || 'system',
      actorEmail: params.actorEmail || 'system',
      action: params.action,
      entityType: params.entityType,
      entityId: params.entityId || '',
      details: params.details.slice(0, 500),
    });
  } catch (error) {
    console.error('Activity log insert failed:', error);
  }
}

function detectImageExtension(buffer: Buffer): { ext: string; mime: string } | null {
  if (buffer.length < 12) return null;
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47
  ) {
    return { ext: '.png', mime: 'image/png' };
  }
  // JPEG: FF D8 FF
  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return { ext: '.jpg', mime: 'image/jpeg' };
  }
  // WebP: RIFF....WEBP
  if (
    buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buffer.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return { ext: '.webp', mime: 'image/webp' };
  }
  return null;
}

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 },
});

const inquiryCreateSchema = z.object({
  fullName: z.string().trim().min(2).max(120),
  businessName: z.string().trim().max(150).optional().default(''),
  phone: z
    .string()
    .trim()
    .min(7)
    .max(25)
    .regex(/^[+0-9()\-\s]+$/, 'Please provide a valid phone number.'),
  email: z.string().trim().email().max(160),
  projectType: z.string().trim().min(2).max(80),
  requiredServices: z.array(z.string().trim().min(1).max(80)).max(12).optional().default([]),
  budgetRange: z.string().trim().max(80).optional().default(''),
  description: z.string().trim().min(10).max(3000),
  expectedTimeline: z.string().trim().max(80).optional().default(''),
});

const inquiryUpdateSchema = z.object({
  fullName: z.string().trim().min(2).max(120).optional(),
  businessName: z.string().trim().max(150).optional(),
  phone: z.string().trim().min(7).max(25).optional(),
  email: z.string().trim().email().max(160).optional(),
  projectType: z.string().trim().min(2).max(80).optional(),
  status: z.enum(INQUIRY_STATUSES).optional(),
  privateNotes: z.string().max(4000).optional(),
  budgetRange: z.string().trim().max(80).optional(),
  expectedTimeline: z.string().trim().max(80).optional(),
});

const messageCreateSchema = z.object({
  fullName: z.string().trim().min(2).max(120),
  phone: z.string().trim().max(25).optional().default(''),
  email: z.string().trim().email().max(160),
  subject: z.string().trim().min(2).max(160).optional().default('General Inquiry'),
  message: z.string().trim().min(10).max(3000),
});

const clientSchema = z.object({
  name: z.string().trim().min(2).max(120),
  businessName: z.string().trim().max(150).optional().default(''),
  phone: z.string().trim().min(7).max(25),
  email: z.string().trim().max(160).optional().default(''),
  projectType: z.string().trim().max(100).optional().default(''),
  projectStatus: z.string().trim().max(60).optional().default('Active'),
  notes: z.string().max(4000).optional().default(''),
});

const projectSchema = z.object({
  title: z.string().trim().min(2).max(140),
  slug: z.string().trim().max(140).optional(),
  category: z.string().trim().min(2).max(80),
  portfolioGroup: z.enum(PORTFOLIO_GROUPS).default('websites'),
  clientLabel: z.string().trim().max(100).optional().default('Concept Showcase'),
  isConcept: z.boolean().optional().default(false),
  summary: z.string().trim().min(5).max(500),
  description: z.string().trim().min(10).max(5000),
  challenge: z.string().trim().max(2000).optional().default(''),
  solution: z.string().trim().max(2000).optional().default(''),
  imageUrl: safeUrlSchema.optional().default(''),
  technologies: z.array(z.string().trim().min(1).max(60)).max(20).optional().default([]),
  liveUrl: safeUrlSchema.optional().default(''),
  displayOrder: z.number().int().min(0).max(999).optional().default(0),
  isFeatured: z.boolean().optional().default(false),
  isPublished: z.boolean().optional().default(true),
});

const serviceSchema = z.object({
  title: z.string().trim().min(2).max(140),
  shortTitle: z.string().trim().min(2).max(80),
  slug: z.string().trim().max(140).optional(),
  category: z.string().trim().min(2).max(60),
  tagline: z.string().trim().min(5).max(300),
  summary: z.string().trim().min(5).max(600),
  description: z.string().trim().min(10).max(5000),
  offerings: z.array(z.string().trim().min(1).max(120)).max(20).optional().default([]),
  benefits: z.array(z.string().trim().min(1).max(300)).max(15).optional().default([]),
  useCases: z.array(z.string().trim().min(1).max(300)).max(15).optional().default([]),
  technologies: z.array(z.string().trim().min(1).max(60)).max(20).optional().default([]),
  faqs: z
    .array(z.object({ q: z.string().trim().min(3).max(300), a: z.string().trim().min(3).max(1000) }))
    .max(20)
    .optional()
    .default([]),
  displayOrder: z.number().int().min(0).max(999).optional().default(0),
  isFeatured: z.boolean().optional().default(true),
  isPublished: z.boolean().optional().default(true),
});

const testimonialSchema = z.object({
  clientName: z.string().trim().min(2).max(120),
  roleTitle: z.string().trim().max(120).optional().default(''),
  organization: z.string().trim().max(140).optional().default(''),
  quote: z.string().trim().min(10).max(1200),
  projectReference: z.string().trim().max(140).optional().default(''),
  isPublished: z.boolean().optional().default(true),
  displayOrder: z.number().int().min(0).max(999).optional().default(0),
});

const adminUserInviteSchema = z.object({
  email: z.string().trim().email().max(160),
  fullName: z.string().trim().min(2).max(120),
  role: z.enum(ADMIN_ROLES),
});

async function startServer() {
  const app = express();
  app.set('trust proxy', true);
  app.use(express.json({ limit: '2mb' }));

  // Baseline security headers (avoid X-Frame-Options so AI Studio iframe preview renders cleanly)
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    next();
  });

  // Safe file serving for uploaded portfolio/founder images
  app.get('/uploads/:filename', (req, res) => {
    const rawName = String(req.params.filename || '');
    if (!/^[a-f0-9-]+\.(png|jpg|webp)$/i.test(rawName)) {
      res.status(400).json({ error: 'Invalid filename.' });
      return;
    }
    const resolved = path.resolve(UPLOADS_DIR, rawName);
    if (!resolved.startsWith(UPLOADS_DIR + path.sep) || !fs.existsSync(resolved)) {
      res.status(404).json({ error: 'File not found.' });
      return;
    }
    res.sendFile(resolved);
  });

  // SEO robots.txt & sitemap.xml
  app.get('/robots.txt', (req, res) => {
    const base = process.env['APP_URL'] || `${req.protocol}://${req.get('host')}`;
    res.type('text/plain').send(
      `User-agent: *\nAllow: /\nDisallow: /admin/\nSitemap: ${base.replace(/\/$/, '')}/sitemap.xml\n`,
    );
  });

  app.get('/sitemap.xml', async (req, res) => {
    const base = (process.env['APP_URL'] || `${req.protocol}://${req.get('host')}`).replace(/\/$/, '');
    const staticRoutes = [
      '/',
      '/about',
      '/services',
      '/portfolio',
      '/portfolio/websites',
      '/portfolio/software',
      '/portfolio/ai-solutions',
      '/process',
      '/contact',
      '/start-project',
      '/faq',
      '/privacy-policy',
      '/terms-and-conditions',
    ];
    let serviceSlugs: string[] = [];
    let projectSlugs: string[] = [];
    try {
      await ensureDatabaseSeeded();
      const sRows = await db
        .select({ slug: services.slug })
        .from(services)
        .where(eq(services.isPublished, true));
      serviceSlugs = sRows.map((s) => `/services/${s.slug}`);
      const pRows = await db
        .select({ slug: projects.slug })
        .from(projects)
        .where(eq(projects.isPublished, true));
      projectSlugs = pRows.map((p) => `/portfolio/project/${p.slug}`);
    } catch {
      // Fall back to static routes if DB is temporarily unreachable
    }
    const urls = [...staticRoutes, ...serviceSlugs, ...projectSlugs]
      .map((route) => `  <url><loc>${base}${route}</loc><changefreq>weekly</changefreq></url>`)
      .join('\n');
    res
      .type('application/xml')
      .send(`<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls}\n</urlset>`);
  });

  // Public site bootstrap endpoint
  app.get('/api/public/site', async (_req, res) => {
    try {
      await ensureDatabaseSeeded();
      const [settingRows, serviceRows, projectRows, testimonialRows] = await Promise.all([
        db.select().from(websiteSettings),
        db
          .select()
          .from(services)
          .where(eq(services.isPublished, true))
          .orderBy(asc(services.displayOrder), asc(services.id)),
        db
          .select()
          .from(projects)
          .where(eq(projects.isPublished, true))
          .orderBy(asc(projects.displayOrder), desc(projects.id)),
        db
          .select()
          .from(testimonials)
          .where(eq(testimonials.isPublished, true))
          .orderBy(asc(testimonials.displayOrder), desc(testimonials.id)),
      ]);

      const settingsMap: Record<string, Record<string, unknown>> = {};
      for (const row of settingRows) {
        settingsMap[row.key] = row.value;
      }

      res.json({
        settings: settingsMap,
        services: serviceRows,
        projects: projectRows,
        testimonials: testimonialRows,
      });
    } catch (error) {
      console.error('Failed to load public site data:', error);
      res.status(500).json({ error: 'Unable to load site content right now.' });
    }
  });

  // Public Project Inquiry Submission
  app.post('/api/public/inquiries', async (req, res) => {
    const parsed = inquiryCreateSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: 'Please check your inquiry details and try again.',
        details: parsed.error.flatten().fieldErrors,
      });
      return;
    }
    try {
      await ensureDatabaseSeeded();
      const data = parsed.data;
      const year = new Date().getFullYear();
      const randomPart = crypto.randomInt(1000, 9999);
      const timePart = Date.now().toString().slice(-3);
      const inquiryCode = `GRK-${year}-${randomPart}${timePart}`;

      const [created] = await db
        .insert(projectInquiries)
        .values({
          inquiryCode,
          fullName: data.fullName,
          businessName: data.businessName,
          phone: data.phone,
          email: data.email.toLowerCase(),
          projectType: data.projectType,
          requiredServices: data.requiredServices,
          budgetRange: data.budgetRange,
          description: data.description,
          expectedTimeline: data.expectedTimeline,
          status: 'New',
          privateNotes: '',
        })
        .returning();

      await logActivity({
        actorUid: 'public',
        actorEmail: data.email.toLowerCase(),
        action: 'inquiry_submitted',
        entityType: 'project_inquiry',
        entityId: created.inquiryCode,
        details: `New ${data.projectType} inquiry from ${data.fullName}${data.businessName ? ` (${data.businessName})` : ''}`,
      });

      res.status(201).json({
        inquiry: {
          id: created.id,
          inquiryCode: created.inquiryCode,
          fullName: created.fullName,
          projectType: created.projectType,
          createdAt: created.createdAt,
        },
      });
    } catch (error) {
      console.error('Failed to save project inquiry:', error);
      res.status(500).json({ error: 'Could not save your inquiry. Please try again shortly.' });
    }
  });

  // Public Contact Form Submission
  app.post('/api/public/messages', async (req, res) => {
    const parsed = messageCreateSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: 'Please check your message fields and try again.',
        details: parsed.error.flatten().fieldErrors,
      });
      return;
    }
    try {
      await ensureDatabaseSeeded();
      const data = parsed.data;
      const [created] = await db
        .insert(contactMessages)
        .values({
          fullName: data.fullName,
          phone: data.phone,
          email: data.email.toLowerCase(),
          subject: data.subject,
          message: data.message,
        })
        .returning();

      await logActivity({
        actorUid: 'public',
        actorEmail: data.email.toLowerCase(),
        action: 'message_received',
        entityType: 'contact_message',
        entityId: String(created.id),
        details: `Contact message from ${data.fullName}: ${data.subject}`,
      });

      res.status(201).json({ ok: true, id: created.id });
    } catch (error) {
      console.error('Failed to save contact message:', error);
      res.status(500).json({ error: 'Could not send your message. Please try again.' });
    }
  });

  // Auth Session Check (Firebase ID token -> PostgreSQL profile)
  app.post('/api/auth/session', requireAuth, async (req: AuthRequest, res) => {
    try {
      await ensureDatabaseSeeded();
      const profile = await syncUserProfile(req.user!);
      const isAuthorized = ['super_admin', 'admin', 'editor'].includes(profile.role);
      if (isAuthorized) {
        await logActivity({
          actorUid: profile.uid,
          actorEmail: profile.email,
          action: 'admin_login',
          entityType: 'profile',
          entityId: String(profile.id),
          details: `Signed in to admin dashboard as ${profile.role}`,
        });
      }
      res.json({ profile, isAuthorized });
    } catch (error) {
      console.error('Session sync failed:', error);
      res.status(500).json({ error: 'Failed to verify user session.' });
    }
  });

  // Protected Admin Overview & Analytics
  app.get('/api/admin/overview', requireAuth, requireAdmin, async (_req, res) => {
    try {
      await ensureDatabaseSeeded();
      const [
        inquiryCounts,
        clientCount,
        projectCount,
        unreadMessagesCount,
        recentLogs,
        monthlyStats,
        recentInquiries,
      ] = await Promise.all([
        db
          .select({
            status: projectInquiries.status,
            count: sql<number>`count(*)::int`,
          })
          .from(projectInquiries)
          .groupBy(projectInquiries.status),
        db.select({ count: sql<number>`count(*)::int` }).from(clients),
        db.select({ count: sql<number>`count(*)::int` }).from(projects),
        db
          .select({ count: sql<number>`count(*)::int` })
          .from(contactMessages)
          .where(eq(contactMessages.isRead, false)),
        db.select().from(activityLogs).orderBy(desc(activityLogs.createdAt)).limit(12),
        db
          .select({
            month: sql<string>`to_char(${projectInquiries.createdAt}, 'YYYY-MM')`,
            count: sql<number>`count(*)::int`,
          })
          .from(projectInquiries)
          .groupBy(sql`to_char(${projectInquiries.createdAt}, 'YYYY-MM')`)
          .orderBy(sql`to_char(${projectInquiries.createdAt}, 'YYYY-MM') ASC`),
        db.select().from(projectInquiries).orderBy(desc(projectInquiries.createdAt)).limit(6),
      ]);

      const statusMap: Record<string, number> = {};
      let totalInquiries = 0;
      for (const row of inquiryCounts) {
        statusMap[row.status] = row.count;
        totalInquiries += row.count;
      }

      res.json({
        metrics: {
          totalInquiries,
          newLeads: statusMap['New'] || 0,
          contactedLeads: statusMap['Contacted'] || 0,
          inProgress: statusMap['In Progress'] || 0,
          completedProjects: statusMap['Completed'] || 0,
          totalClients: clientCount[0]?.count || 0,
          publishedPortfolio: projectCount[0]?.count || 0,
          unreadMessages: unreadMessagesCount[0]?.count || 0,
        },
        statusBreakdown: INQUIRY_STATUSES.map((status) => ({
          status,
          count: statusMap[status] || 0,
        })),
        monthlyInquiries: monthlyStats,
        recentActivities: recentLogs,
        recentInquiries,
      });
    } catch (error) {
      console.error('Overview load failed:', error);
      res.status(500).json({ error: 'Unable to load dashboard analytics.' });
    }
  });

  // Protected File Upload (Portfolio / Founder Images)
  app.post(
    '/api/admin/upload',
    requireAuth,
    requireAdmin,
    upload.single('file'),
    async (req: AuthRequest, res) => {
      try {
        const file = req.file;
        if (!file || !file.buffer) {
          res.status(400).json({ error: 'No image file provided.' });
          return;
        }
        const detected = detectImageExtension(file.buffer);
        if (!detected) {
          res.status(400).json({
            error: 'Unsupported file type. Please upload a valid PNG, JPEG, or WebP image.',
          });
          return;
        }
        const filename = `${crypto.randomUUID()}${detected.ext}`;
        const destination = path.resolve(UPLOADS_DIR, filename);
        if (!destination.startsWith(UPLOADS_DIR + path.sep)) {
          res.status(400).json({ error: 'Invalid upload destination.' });
          return;
        }
        await fs.promises.writeFile(destination, file.buffer);
        await logActivity({
          actorUid: req.profile!.uid,
          actorEmail: req.profile!.email,
          action: 'image_uploaded',
          entityType: 'upload',
          entityId: filename,
          details: `Uploaded ${detected.mime} image (${Math.round(file.size / 1024)} KB)`,
        });
        res.status(201).json({ url: `/uploads/${filename}` });
      } catch (error) {
        console.error('Upload failed:', error);
        res.status(500).json({ error: 'Failed to store uploaded image.' });
      }
    },
  );

  // Admin Project Inquiries CRUD
  app.get('/api/admin/inquiries', requireAuth, requireAdmin, async (_req, res) => {
    try {
      const rows = await db
        .select()
        .from(projectInquiries)
        .orderBy(desc(projectInquiries.createdAt));
      res.json({ inquiries: rows });
    } catch (error) {
      console.error('Failed to fetch inquiries:', error);
      res.status(500).json({ error: 'Failed to load project inquiries.' });
    }
  });

  app.patch('/api/admin/inquiries/:id', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
    const id = parseIdParam(req.params.id);
    if (!id) {
      res.status(400).json({ error: 'Invalid inquiry ID.' });
      return;
    }
    const parsed = inquiryUpdateSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid inquiry update fields.' });
      return;
    }
    try {
      const [updated] = await db
        .update(projectInquiries)
        .set({ ...parsed.data, updatedAt: new Date() })
        .where(eq(projectInquiries.id, id))
        .returning();
      if (!updated) {
        res.status(404).json({ error: 'Inquiry not found.' });
        return;
      }
      await logActivity({
        actorUid: req.profile!.uid,
        actorEmail: req.profile!.email,
        action: 'inquiry_updated',
        entityType: 'project_inquiry',
        entityId: updated.inquiryCode,
        details: `Updated inquiry for ${updated.fullName} (status: ${updated.status})`,
      });
      res.json({ inquiry: updated });
    } catch (error) {
      console.error('Failed to update inquiry:', error);
      res.status(500).json({ error: 'Failed to update inquiry.' });
    }
  });

  app.post(
    '/api/admin/inquiries/:id/convert-client',
    requireAuth,
    requireAdmin,
    async (req: AuthRequest, res) => {
      const id = parseIdParam(req.params.id);
      if (!id) {
        res.status(400).json({ error: 'Invalid inquiry ID.' });
        return;
      }
      try {
        const [inq] = await db
          .select()
          .from(projectInquiries)
          .where(eq(projectInquiries.id, id))
          .limit(1);
        if (!inq) {
          res.status(404).json({ error: 'Inquiry not found.' });
          return;
        }
        const [created] = await db
          .insert(clients)
          .values({
            name: inq.fullName,
            businessName: inq.businessName,
            phone: inq.phone,
            email: inq.email,
            projectType: inq.projectType,
            projectStatus: 'In Progress',
            notes: inq.privateNotes || inq.description,
            sourceInquiryId: inq.id,
          })
          .returning();

        await db
          .update(projectInquiries)
          .set({ status: 'In Progress', updatedAt: new Date() })
          .where(eq(projectInquiries.id, inq.id));

        await logActivity({
          actorUid: req.profile!.uid,
          actorEmail: req.profile!.email,
          action: 'inquiry_converted',
          entityType: 'client',
          entityId: String(created.id),
          details: `Converted inquiry ${inq.inquiryCode} to client ${created.name}`,
        });

        res.status(201).json({ client: created });
      } catch (error) {
        console.error('Failed to convert inquiry to client:', error);
        res.status(500).json({ error: 'Failed to convert inquiry to client.' });
      }
    },
  );

  app.delete('/api/admin/inquiries/:id', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
    const id = parseIdParam(req.params.id);
    if (!id) {
      res.status(400).json({ error: 'Invalid inquiry ID.' });
      return;
    }
    try {
      const [deleted] = await db
        .delete(projectInquiries)
        .where(eq(projectInquiries.id, id))
        .returning();
      if (!deleted) {
        res.status(404).json({ error: 'Inquiry not found.' });
        return;
      }
      await logActivity({
        actorUid: req.profile!.uid,
        actorEmail: req.profile!.email,
        action: 'inquiry_deleted',
        entityType: 'project_inquiry',
        entityId: deleted.inquiryCode,
        details: `Deleted inquiry ${deleted.inquiryCode} (${deleted.fullName})`,
      });
      res.json({ ok: true });
    } catch (error) {
      console.error('Failed to delete inquiry:', error);
      res.status(500).json({ error: 'Failed to delete inquiry.' });
    }
  });

  // Admin Clients CRUD
  app.get('/api/admin/clients', requireAuth, requireAdmin, async (_req, res) => {
    try {
      const rows = await db.select().from(clients).orderBy(desc(clients.createdAt));
      res.json({ clients: rows });
    } catch (error) {
      console.error('Failed to fetch clients:', error);
      res.status(500).json({ error: 'Failed to load clients.' });
    }
  });

  app.post('/api/admin/clients', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
    const parsed = clientSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid client details.' });
      return;
    }
    try {
      const [created] = await db.insert(clients).values(parsed.data).returning();
      await logActivity({
        actorUid: req.profile!.uid,
        actorEmail: req.profile!.email,
        action: 'client_created',
        entityType: 'client',
        entityId: String(created.id),
        details: `Added client ${created.name}`,
      });
      res.status(201).json({ client: created });
    } catch (error) {
      console.error('Failed to create client:', error);
      res.status(500).json({ error: 'Failed to add client.' });
    }
  });

  app.patch('/api/admin/clients/:id', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
    const id = parseIdParam(req.params.id);
    if (!id) {
      res.status(400).json({ error: 'Invalid client ID.' });
      return;
    }
    const parsed = clientSchema.partial().safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid client update.' });
      return;
    }
    try {
      const [updated] = await db
        .update(clients)
        .set({ ...parsed.data, updatedAt: new Date() })
        .where(eq(clients.id, id))
        .returning();
      if (!updated) {
        res.status(404).json({ error: 'Client not found.' });
        return;
      }
      await logActivity({
        actorUid: req.profile!.uid,
        actorEmail: req.profile!.email,
        action: 'client_updated',
        entityType: 'client',
        entityId: String(updated.id),
        details: `Updated client ${updated.name}`,
      });
      res.json({ client: updated });
    } catch (error) {
      console.error('Failed to update client:', error);
      res.status(500).json({ error: 'Failed to update client.' });
    }
  });

  app.delete('/api/admin/clients/:id', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
    const id = parseIdParam(req.params.id);
    if (!id) {
      res.status(400).json({ error: 'Invalid client ID.' });
      return;
    }
    try {
      const [deleted] = await db.delete(clients).where(eq(clients.id, id)).returning();
      if (!deleted) {
        res.status(404).json({ error: 'Client not found.' });
        return;
      }
      await logActivity({
        actorUid: req.profile!.uid,
        actorEmail: req.profile!.email,
        action: 'client_deleted',
        entityType: 'client',
        entityId: String(deleted.id),
        details: `Deleted client ${deleted.name}`,
      });
      res.json({ ok: true });
    } catch (error) {
      console.error('Failed to delete client:', error);
      res.status(500).json({ error: 'Failed to delete client.' });
    }
  });

  // Admin Projects CRUD
  app.get('/api/admin/projects', requireAuth, requireAdmin, async (_req, res) => {
    try {
      const rows = await db
        .select()
        .from(projects)
        .orderBy(asc(projects.displayOrder), desc(projects.id));
      res.json({ projects: rows });
    } catch (error) {
      console.error('Failed to fetch projects:', error);
      res.status(500).json({ error: 'Failed to load portfolio projects.' });
    }
  });

  app.post('/api/admin/projects', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
    const parsed = projectSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid project fields.', details: parsed.error.flatten().fieldErrors });
      return;
    }
    try {
      const data = parsed.data;
      const slug = sanitizeSlug(data.slug || data.title) || `project-${Date.now()}`;
      const [created] = await db
        .insert(projects)
        .values({ ...data, slug })
        .returning();
      await logActivity({
        actorUid: req.profile!.uid,
        actorEmail: req.profile!.email,
        action: 'project_created',
        entityType: 'project',
        entityId: created.slug,
        details: `Added portfolio project "${created.title}"`,
      });
      res.status(201).json({ project: created });
    } catch (error) {
      console.error('Failed to create project:', error);
      res.status(500).json({ error: 'Failed to create project (ensure slug is unique).' });
    }
  });

  app.patch('/api/admin/projects/:id', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
    const id = parseIdParam(req.params.id);
    if (!id) {
      res.status(400).json({ error: 'Invalid project ID.' });
      return;
    }
    const parsed = projectSchema.partial().safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid project update fields.' });
      return;
    }
    try {
      const updates: Record<string, unknown> = { ...parsed.data, updatedAt: new Date() };
      if (typeof parsed.data.slug === 'string' && parsed.data.slug.trim()) {
        updates['slug'] = sanitizeSlug(parsed.data.slug);
      }
      const [updated] = await db
        .update(projects)
        .set(updates)
        .where(eq(projects.id, id))
        .returning();
      if (!updated) {
        res.status(404).json({ error: 'Project not found.' });
        return;
      }
      await logActivity({
        actorUid: req.profile!.uid,
        actorEmail: req.profile!.email,
        action: 'project_updated',
        entityType: 'project',
        entityId: updated.slug,
        details: `Updated portfolio project "${updated.title}"`,
      });
      res.json({ project: updated });
    } catch (error) {
      console.error('Failed to update project:', error);
      res.status(500).json({ error: 'Failed to update project.' });
    }
  });

  app.delete('/api/admin/projects/:id', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
    const id = parseIdParam(req.params.id);
    if (!id) {
      res.status(400).json({ error: 'Invalid project ID.' });
      return;
    }
    try {
      const [deleted] = await db.delete(projects).where(eq(projects.id, id)).returning();
      if (!deleted) {
        res.status(404).json({ error: 'Project not found.' });
        return;
      }
      await logActivity({
        actorUid: req.profile!.uid,
        actorEmail: req.profile!.email,
        action: 'project_deleted',
        entityType: 'project',
        entityId: deleted.slug,
        details: `Deleted portfolio project "${deleted.title}"`,
      });
      res.json({ ok: true });
    } catch (error) {
      console.error('Failed to delete project:', error);
      res.status(500).json({ error: 'Failed to delete project.' });
    }
  });

  // Admin Services CRUD
  app.get('/api/admin/services', requireAuth, requireAdmin, async (_req, res) => {
    try {
      const rows = await db
        .select()
        .from(services)
        .orderBy(asc(services.displayOrder), asc(services.id));
      res.json({ services: rows });
    } catch (error) {
      console.error('Failed to fetch services:', error);
      res.status(500).json({ error: 'Failed to load services.' });
    }
  });

  app.post('/api/admin/services', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
    const parsed = serviceSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid service fields.' });
      return;
    }
    try {
      const data = parsed.data;
      const slug = sanitizeSlug(data.slug || data.shortTitle || data.title);
      const [created] = await db
        .insert(services)
        .values({ ...data, slug })
        .returning();
      await logActivity({
        actorUid: req.profile!.uid,
        actorEmail: req.profile!.email,
        action: 'service_created',
        entityType: 'service',
        entityId: created.slug,
        details: `Added service "${created.title}"`,
      });
      res.status(201).json({ service: created });
    } catch (error) {
      console.error('Failed to create service:', error);
      res.status(500).json({ error: 'Failed to create service.' });
    }
  });

  app.patch('/api/admin/services/:id', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
    const id = parseIdParam(req.params.id);
    if (!id) {
      res.status(400).json({ error: 'Invalid service ID.' });
      return;
    }
    const parsed = serviceSchema.partial().safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid service update fields.' });
      return;
    }
    try {
      const updates: Record<string, unknown> = { ...parsed.data, updatedAt: new Date() };
      if (typeof parsed.data.slug === 'string' && parsed.data.slug.trim()) {
        updates['slug'] = sanitizeSlug(parsed.data.slug);
      }
      const [updated] = await db
        .update(services)
        .set(updates)
        .where(eq(services.id, id))
        .returning();
      if (!updated) {
        res.status(404).json({ error: 'Service not found.' });
        return;
      }
      await logActivity({
        actorUid: req.profile!.uid,
        actorEmail: req.profile!.email,
        action: 'service_updated',
        entityType: 'service',
        entityId: updated.slug,
        details: `Updated service "${updated.title}"`,
      });
      res.json({ service: updated });
    } catch (error) {
      console.error('Failed to update service:', error);
      res.status(500).json({ error: 'Failed to update service.' });
    }
  });

  app.delete('/api/admin/services/:id', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
    const id = parseIdParam(req.params.id);
    if (!id) {
      res.status(400).json({ error: 'Invalid service ID.' });
      return;
    }
    try {
      const [deleted] = await db.delete(services).where(eq(services.id, id)).returning();
      if (!deleted) {
        res.status(404).json({ error: 'Service not found.' });
        return;
      }
      await logActivity({
        actorUid: req.profile!.uid,
        actorEmail: req.profile!.email,
        action: 'service_deleted',
        entityType: 'service',
        entityId: deleted.slug,
        details: `Deleted service "${deleted.title}"`,
      });
      res.json({ ok: true });
    } catch (error) {
      console.error('Failed to delete service:', error);
      res.status(500).json({ error: 'Failed to delete service.' });
    }
  });

  // Admin Testimonials CRUD
  app.get('/api/admin/testimonials', requireAuth, requireAdmin, async (_req, res) => {
    try {
      const rows = await db
        .select()
        .from(testimonials)
        .orderBy(asc(testimonials.displayOrder), desc(testimonials.id));
      res.json({ testimonials: rows });
    } catch (error) {
      console.error('Failed to load testimonials:', error);
      res.status(500).json({ error: 'Failed to load testimonials.' });
    }
  });

  app.post('/api/admin/testimonials', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
    const parsed = testimonialSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid testimonial details.' });
      return;
    }
    try {
      const [created] = await db.insert(testimonials).values(parsed.data).returning();
      await logActivity({
        actorUid: req.profile!.uid,
        actorEmail: req.profile!.email,
        action: 'testimonial_created',
        entityType: 'testimonial',
        entityId: String(created.id),
        details: `Added testimonial from ${created.clientName}`,
      });
      res.status(201).json({ testimonial: created });
    } catch (error) {
      console.error('Failed to create testimonial:', error);
      res.status(500).json({ error: 'Failed to save testimonial.' });
    }
  });

  app.patch('/api/admin/testimonials/:id', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
    const id = parseIdParam(req.params.id);
    if (!id) {
      res.status(400).json({ error: 'Invalid testimonial ID.' });
      return;
    }
    const parsed = testimonialSchema.partial().safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid testimonial update.' });
      return;
    }
    try {
      const [updated] = await db
        .update(testimonials)
        .set({ ...parsed.data, updatedAt: new Date() })
        .where(eq(testimonials.id, id))
        .returning();
      if (!updated) {
        res.status(404).json({ error: 'Testimonial not found.' });
        return;
      }
      await logActivity({
        actorUid: req.profile!.uid,
        actorEmail: req.profile!.email,
        action: 'testimonial_updated',
        entityType: 'testimonial',
        entityId: String(updated.id),
        details: `Updated testimonial from ${updated.clientName}`,
      });
      res.json({ testimonial: updated });
    } catch (error) {
      console.error('Failed to update testimonial:', error);
      res.status(500).json({ error: 'Failed to update testimonial.' });
    }
  });

  app.delete('/api/admin/testimonials/:id', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
    const id = parseIdParam(req.params.id);
    if (!id) {
      res.status(400).json({ error: 'Invalid testimonial ID.' });
      return;
    }
    try {
      const [deleted] = await db.delete(testimonials).where(eq(testimonials.id, id)).returning();
      if (!deleted) {
        res.status(404).json({ error: 'Testimonial not found.' });
        return;
      }
      await logActivity({
        actorUid: req.profile!.uid,
        actorEmail: req.profile!.email,
        action: 'testimonial_deleted',
        entityType: 'testimonial',
        entityId: String(deleted.id),
        details: `Deleted testimonial from ${deleted.clientName}`,
      });
      res.json({ ok: true });
    } catch (error) {
      console.error('Failed to delete testimonial:', error);
      res.status(500).json({ error: 'Failed to delete testimonial.' });
    }
  });

  // Admin Contact Messages
  app.get('/api/admin/messages', requireAuth, requireAdmin, async (_req, res) => {
    try {
      const rows = await db
        .select()
        .from(contactMessages)
        .orderBy(desc(contactMessages.createdAt));
      res.json({ messages: rows });
    } catch (error) {
      console.error('Failed to load contact messages:', error);
      res.status(500).json({ error: 'Failed to load messages.' });
    }
  });

  app.patch('/api/admin/messages/:id', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
    const id = parseIdParam(req.params.id);
    if (!id) {
      res.status(400).json({ error: 'Invalid message ID.' });
      return;
    }
    const isRead = Boolean(req.body?.isRead);
    try {
      const [updated] = await db
        .update(contactMessages)
        .set({ isRead })
        .where(eq(contactMessages.id, id))
        .returning();
      if (!updated) {
        res.status(404).json({ error: 'Message not found.' });
        return;
      }
      res.json({ message: updated });
    } catch (error) {
      console.error('Failed to update message:', error);
      res.status(500).json({ error: 'Failed to update message.' });
    }
  });

  app.delete('/api/admin/messages/:id', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
    const id = parseIdParam(req.params.id);
    if (!id) {
      res.status(400).json({ error: 'Invalid message ID.' });
      return;
    }
    try {
      const [deleted] = await db
        .delete(contactMessages)
        .where(eq(contactMessages.id, id))
        .returning();
      if (!deleted) {
        res.status(404).json({ error: 'Message not found.' });
        return;
      }
      await logActivity({
        actorUid: req.profile!.uid,
        actorEmail: req.profile!.email,
        action: 'message_deleted',
        entityType: 'contact_message',
        entityId: String(deleted.id),
        details: `Deleted message from ${deleted.fullName}`,
      });
      res.json({ ok: true });
    } catch (error) {
      console.error('Failed to delete message:', error);
      res.status(500).json({ error: 'Failed to delete message.' });
    }
  });

  // Admin Website Settings / Content / SEO Management
  app.get('/api/admin/settings', requireAuth, requireAdmin, async (_req, res) => {
    try {
      await ensureDatabaseSeeded();
      const rows = await db.select().from(websiteSettings);
      const settings: Record<string, Record<string, unknown>> = {};
      for (const row of rows) {
        settings[row.key] = row.value;
      }
      res.json({ settings });
    } catch (error) {
      console.error('Failed to fetch settings:', error);
      res.status(500).json({ error: 'Failed to load website settings.' });
    }
  });

  app.put('/api/admin/settings/:key', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
    const key = String(req.params.key || '').trim();
    if (!['company', 'homepage', 'about', 'seo'].includes(key)) {
      res.status(400).json({ error: 'Invalid settings section.' });
      return;
    }
    const payload = req.body?.value;
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      res.status(400).json({ error: 'Settings payload must be an object.' });
      return;
    }
    try {
      const [saved] = await db
        .insert(websiteSettings)
        .values({ key, value: payload as Record<string, unknown>, updatedAt: new Date() })
        .onConflictDoUpdate({
          target: websiteSettings.key,
          set: { value: payload as Record<string, unknown>, updatedAt: new Date() },
        })
        .returning();
      await logActivity({
        actorUid: req.profile!.uid,
        actorEmail: req.profile!.email,
        action: 'settings_updated',
        entityType: 'website_settings',
        entityId: key,
        details: `Updated website configuration section "${key}"`,
      });
      res.json({ setting: saved });
    } catch (error) {
      console.error('Failed to save setting:', error);
      res.status(500).json({ error: 'Failed to save settings.' });
    }
  });

  // Admin User Management (Restricted to super_admin / admin)
  app.get('/api/admin/users', requireAuth, requireAdmin, requireSuperAdmin, async (_req, res) => {
    try {
      const rows = await db.select().from(profiles).orderBy(asc(profiles.createdAt));
      res.json({ users: rows });
    } catch (error) {
      console.error('Failed to load users:', error);
      res.status(500).json({ error: 'Failed to load admin users.' });
    }
  });

  app.post('/api/admin/users', requireAuth, requireAdmin, requireSuperAdmin, async (req: AuthRequest, res) => {
    const parsed = adminUserInviteSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Please enter a valid email, name, and role.' });
      return;
    }
    try {
      const email = parsed.data.email.toLowerCase();
      const placeholderUid = `pending:${crypto.randomUUID()}`;
      const [created] = await db
        .insert(profiles)
        .values({
          uid: placeholderUid,
          email,
          fullName: parsed.data.fullName,
          role: parsed.data.role,
          avatarUrl: '',
        })
        .onConflictDoUpdate({
          target: profiles.email,
          set: {
            fullName: parsed.data.fullName,
            role: parsed.data.role,
            updatedAt: new Date(),
          },
        })
        .returning();

      await logActivity({
        actorUid: req.profile!.uid,
        actorEmail: req.profile!.email,
        action: 'admin_user_saved',
        entityType: 'profile',
        entityId: String(created.id),
        details: `Authorized ${created.email} with role ${created.role}`,
      });
      res.status(201).json({ user: created });
    } catch (error) {
      console.error('Failed to authorize admin user:', error);
      res.status(500).json({ error: 'Failed to save user role.' });
    }
  });

  app.patch('/api/admin/users/:id', requireAuth, requireAdmin, requireSuperAdmin, async (req: AuthRequest, res) => {
    const id = parseIdParam(req.params.id);
    const role = String(req.body?.role || '');
    if (!id || !ADMIN_ROLES.includes(role as (typeof ADMIN_ROLES)[number])) {
      res.status(400).json({ error: 'Invalid user or role.' });
      return;
    }
    try {
      const [updated] = await db
        .update(profiles)
        .set({ role, updatedAt: new Date() })
        .where(eq(profiles.id, id))
        .returning();
      if (!updated) {
        res.status(404).json({ error: 'User not found.' });
        return;
      }
      await logActivity({
        actorUid: req.profile!.uid,
        actorEmail: req.profile!.email,
        action: 'admin_role_updated',
        entityType: 'profile',
        entityId: String(updated.id),
        details: `Changed role for ${updated.email} to ${role}`,
      });
      res.json({ user: updated });
    } catch (error) {
      console.error('Failed to update user role:', error);
      res.status(500).json({ error: 'Failed to update user role.' });
    }
  });

  app.delete('/api/admin/users/:id', requireAuth, requireAdmin, requireSuperAdmin, async (req: AuthRequest, res) => {
    const id = parseIdParam(req.params.id);
    if (!id) {
      res.status(400).json({ error: 'Invalid user ID.' });
      return;
    }
    if (req.profile!.id === id) {
      res.status(400).json({ error: 'You cannot remove your own administrator account.' });
      return;
    }
    try {
      const [deleted] = await db.delete(profiles).where(eq(profiles.id, id)).returning();
      if (!deleted) {
        res.status(404).json({ error: 'User not found.' });
        return;
      }
      await logActivity({
        actorUid: req.profile!.uid,
        actorEmail: req.profile!.email,
        action: 'admin_user_deleted',
        entityType: 'profile',
        entityId: String(deleted.id),
        details: `Removed user ${deleted.email}`,
      });
      res.json({ ok: true });
    } catch (error) {
      console.error('Failed to delete user:', error);
      res.status(500).json({ error: 'Failed to remove user.' });
    }
  });

  // Admin Activity Logs
  app.get('/api/admin/logs', requireAuth, requireAdmin, async (_req, res) => {
    try {
      const rows = await db
        .select()
        .from(activityLogs)
        .orderBy(desc(activityLogs.createdAt))
        .limit(100);
      res.json({ logs: rows });
    } catch (error) {
      console.error('Failed to load activity logs:', error);
      res.status(500).json({ error: 'Failed to load activity logs.' });
    }
  });

  // Handle unknown API routes before SPA fallback
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  // Global error handler (including multer file size errors)
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    console.error('Unhandled server error:', err);
    if (err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE') {
      res.status(400).json({ error: 'Image must be smaller than 5 MB.' });
      return;
    }
    res.status(500).json({ error: 'An unexpected server error occurred.' });
  });

  if (!isProduction) {
    const { createServer } = await import('vite');
    const vite = await createServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`GENRAKSHAK server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((error) => {
  console.error('Fatal server startup error:', error);
  process.exit(1);
});

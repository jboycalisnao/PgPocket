# Workspace Agent Guidelines

## Project Initiation & Global Design Reusability Mandate

At the initiation of any project, the specifications in `design.md` and `forms.md` serve as the authoritative, globally reusable foundation for the entire codebase:

- **Globally Reusable Design & Form System**: All design tokens, layout patterns, and custom form components (`src/components/forms/`) MUST be globally shared and reused across all component files, modals, tables, and views.
- **No Unstyled or Ad-Hoc Native Controls**: Do NOT create one-off native `<select>`, `<datalist>`, `<input>`, `<input type="date">`, `<textarea>`, `<input type="radio">`, `<input type="checkbox">`, or inconsistent `<button>` elements inside individual feature components. Always import and compose the standardized form primitives from `src/components/forms`.

---

## Layout, Navigation & Routing Standards

1. **Full-Viewport Width Content**:
   - Always use the full width of the viewport (`w-full`, `flex-1 min-w-0`) for main content areas, dashboards, data tables, and card grids.
   - Do NOT constrain main application views inside narrow centered wrappers (e.g., avoid `max-w-7xl mx-auto` on page containers).

2. **Collapsible Side Navigation**:
   - Position the primary navigation bar on the side as a collapsible sidebar rather than a top navigation bar.
   - Support an **expanded state** (showing full navigation labels, primary actions, and branding) and a **collapsed icon-only rail** (with hover tooltips/titles) to maximize horizontal workspace, persisting the user's collapse preference in `localStorage`.
   - Provide a responsive slide-out drawer with a backdrop overlay on mobile viewports.

3. **DOM URL Routing & Address Bar Reflection**:
   - Use client-side DOM routing (e.g., `react-router-dom`) so that all pages, navigation tabs, active query filters, and opened records or modals (viewing a record, creating a new record, editing a record) are reflected directly in the browser's URL address bar.
   - Ensure all routes and record views support direct deep-linking, bookmarking, and native browser **Back** and **Forward** history navigation.

4. **Centered Copyright Footer**:
   - Application footers must use a clean, single centered copyright text line (`text-center text-xs`).
   - Do NOT use left/right split promotional text or secondary system tagline labels in the footer.

---

## UI & Frontend Standards (Anti AI-Slop)

When designing, building, or modifying any UI, HTML, CSS, or frontend components:

1. **Light Mode by Default**:
   - Always use a clean, professional, accessible light background by default (`#ffffff`, `#f8fafc`, `#f1f5f9`).
   - Do NOT default to dark backgrounds (`#0d1117`, `#000000`, etc.) unless the user explicitly asks for it.

2. **No Glowing Borders or Box Shadows**:
   - Do NOT use neon glow effects, `box-shadow: 0 0 ...`, glowing outlines, focus rings with blur halos, or gradient borders.
   - Use crisp, subtle 1px solid borders (`#e2e8f0`, `#cbd5e1`, `#d0d7de`).

3. **No Fake Status Pills & No Pills Above Text**:
   - Do NOT add decorative pills/capsules in headers (e.g., `API EXPLORER`, `AI POWERED`, `v1.0 BETA`).
   - Do NOT place pills, capsules, or chips above page titles or text blocks.
   - Only use tags/pills when they represent actual domain data attributes (e.g., table status labels).

4. **No Pulsing Green Dots**:
   - Do NOT use faux status dots (green pulsating dots with `box-shadow` glows).

5. **Strict Font Hierarchy (12, 16, 18, 24 px)**:
   - Use the `Segoe UI` font stack (`'Segoe UI', -apple-system, BlinkMacSystemFont, Roboto, sans-serif`) with high-contrast text (`#0f172a` / `#1e293b`).
   - Strictly adhere to the 4-tier font scale:
     - **12px** (`text-xs`): Helper text, form labels, form hints/errors, small badges, metadata, captions.
     - **16px** (`text-base`): Default body copy, form inputs, standard buttons, table cell content.
     - **18px** (`text-lg`): Section titles, modal headers, card titles.
     - **24px** (`text-2xl`): Main page titles, top-level dashboard headings.

6. **Page Titles Without Subtitles**:
   - Webpage titles inside pages must NOT include subtitles or explanatory subtext underneath the title.
   - Keep page headers direct, clean, and self-explanatory without unnecessary filler text.

7. **Tailwind CSS Border Radius Standards**:
   - Use `rounded-md` (`border-radius: 0.375rem`) for all boxes, cards, containers, panels, modals, tables, text inputs, and dropdown menus.
   - Use `rounded-sm` (`border-radius: 0.125rem`) for smaller buttons, standard action buttons, pills, tags, chips, checkboxes, and small badges.

8. **Notifications & Modals (No Native Browser Alerts & No Dark Modal Headers)**:
   - Never use native browser dialogs (`window.alert()`, `window.confirm()`, `window.prompt()`).
   - Convert all alert interactions into toast notifications positioned at the top-left of the viewport (for non-blocking status messages) or custom modal dialogs (for confirmations and critical prompts) designed according to project specifications.
   - **STRICT PROHIBITION ON DARK MODAL HEADERS**: Never create modals, dialogs, preview sheets, or document viewers with dark/inverted headers or title bars (e.g., do NOT use `bg-slate-800`, `bg-slate-900`, dark navy, or black toolbars). All modal headers and action strips MUST use clean, professional light backgrounds (`bg-white` or `bg-slate-50`), crisp 1px borders (`border-b border-slate-200`), high-contrast dark text (`text-slate-900`), and standardized `UmrButton` controls.

9. **Custom Globally Reusable Form Components**:
   - All forms, modals, and interactive filter toolbars must use custom, globally reusable form components defined in `forms.md` and implemented in `src/components/forms/`:
     - **Text & Data Inputs** (text, email, tel, and number inputs with optional icons, validation errors, and read-only states)
     - **Multi-Line Textareas** (with helper and error states)
     - **Searchable Dropdowns** (custom searchable select combobox with live inline filtering, keyboard navigation, compact filter mode, and optional custom value entry)
     - **Custom Calendar Date Pickers** (interactive calendar popover replacing native `<input type="date">`, with day grid, fast month/year picker grids, min/max date constraints, and `"Today"` shortcut)
     - **Radio Select Groups** (segmented cards and inline radio controls)
     - **Checkboxes & Checklists** (custom checkboxes with `rounded-sm` indicators and multi-column checklist grids)
     - **Standardized Buttons** (`primary`, `secondary`, `outline`, `subtle`, `danger`, and `ghost` variants with `rounded-sm` corners)
     - **Form Section Headers** (numbered section headers for structured forms)

10. **Design & Form System References**:
    - Refer to `design.md` for complete details on the color palette, typography tokens, notification patterns, and image/branding requirements.
    - Refer to `forms.md` for complete specifications on custom form components and their global reuse across all component files.

11. **Auto-Generated Documents & Forms Registry (`formslist.md`)**:
    - `formslist.md` serves as the authoritative single source of truth for all system-generated forms, official printable documents, document codes, paper dimensions, print orientations, and generation rules.
    - Whenever creating, modifying, or handling any auto-generated documents, printable layouts, or official exports (e.g., Declaration of Members batch documents, Official Receipts, membership certificates):
      - Explicitly reference and adhere to the document codes, dimensions, and layout rules in `formslist.md`.
      - Always apply the standardized **Global Document Header Template** (`src/components/forms/GlobalDocumentHeader.tsx`) to the top of all system-generated documents and printable forms.
      - Ensure strict consistency across the codebase and keep `formslist.md` updated whenever new document types or generation triggers are introduced.

12. **Singular & Plural Grammar Formatting Rules**:
    - Always dynamically evaluate quantity/count when rendering nouns or unit labels (e.g. `Enrollee(s)`, `Volunteer(s)`, `Member(s)`, `Batch(es)`, `Record(s)`, `Council(s)`).
    - If the count is 1, do NOT append an "s" (or "es"):
      - `1 Enrollee` (NOT `1 Enrollees` / `1 ENROLLEES`)
      - `1 Volunteer` (NOT `1 Volunteers`)
      - `1 Member` (NOT `1 Members`)
      - `1 Batch` (NOT `1 Batches`)
      - `1 Record` (NOT `1 Records`)
    - If the count is 0 or greater than 1, use the proper plural form (`0 Enrollees`, `5 Volunteers`, `2 Batches`).
    - Use the helper utility `pluralize(count, 'Enrollee', 'Enrollees')` from `src/utils/documentUtils.ts` or inline ternary checks (`count === 1 ? 'singular' : 'plural'`).

13. **DOM Batch Single-Plan Invariance Rule**:
    - Every Declaration of Members (DOM) batch must strictly and exclusively contain applicants/enrollees with the **identical MAAB insurance plan** (e.g., Classic, Bronze, Silver, Gold, Platinum).
    - Never permit adding, importing, or assigning an applicant into a DOM batch that carries a different plan tier (e.g., a Classic plan DOM batch shall only contain applicants with Classic membership).
    - In all application approval and batch-creation workflows, candidate batches and candidate applicants must be filtered to match the target batch's insurance plan.

14. **No Emojis (Icons Only)**:
    - Never use Unicode emojis (e.g. 🩸, 🏥, 📋, 👥, ⚠️, ✅, ❌, etc.) anywhere in the application UI, headers, navigation, labels, buttons, cards, tables, toasts, modals, or official documents.
    - Always use standardized, clean vector SVG icons from `lucide-react` (e.g. `<Droplet />`, `<HeartPulse />`, `<FileText />`, `<Users />`, `<AlertTriangle />`, `<CheckCircle2 />`, `<XCircle />`).
    - Do NOT style vector SVG icons with cartoonish solid fills that mimic emojis (e.g. avoid `fill-red-600` on `<Droplet />` to mimic a blood drop emoji). Maintain crisp, professional, stroke-based outline icons with standard stroke weights.

15. **No Redundant Explanatory Banners or Rule Information Cards**:
    - Never add decorative or informational callout cards, policy boxes, or banner strips explaining internal mechanics, data scoping, or system rules to users (e.g. avoid banners like "Strict Council-Scoped Isolation: ...", "Council Enrollment Policy: Open (No Slot Limit)", "Record Separation Policy: ...", "DOM Workflow & Enrollment Rule: ...", "Restricted Access Scope: ...", "Single-Plan Rule Enforced: ...", "Program Purpose & Age Policy: ...").
    - Users do not need meta-explanations of system logic or scoping boundaries. Keep the UI direct, focused on real data and active controls without filler explanatory notice bars.

16. **No Third-Party Vendor / Provider Branding or Technical Infrastructure Details in User Interface**:
    - Never expose internal infrastructure names, vendor or service provider brands (e.g. `ntfy`, `Supabase`, connection protocols like `SSE` / `Server-Sent Events`, API endpoints, or server URLs) in user-facing UI copy, labels, headers, modals, toasts, or helper texts.
    - Users do not need to know the technical provider or internal protocol mechanics. Always use clean, functional domain terminology (e.g., "Push Notifications", "Chapter Announcements & Alerts", "Real-Time Updates", "Cloud Database Sync") without exposing underlying third-party service names or implementation details.

17. **No Decorative Taglines, Faux Verification Footers, or Institutional Metadata Stamps**:
    - Never add decorative institutional tagline footers, faux certification stamps, artificial verification strips, or boilerplate status captions to cards, containers, panels, modals, or view layouts (e.g. avoid texts like `"Public Status Inquiry • Philippine Red Cross Iloilo Chapter"`, `"Registry Record • Verified by Philippine Red Cross Iloilo Chapter Youth Department"`, `"Online Application Tracking • Philippine Red Cross"`, `"Official Record Stamp: ..."`).
    - Keep cards, panels, and dialogs focused strictly on active functional controls, direct content, and real domain data without adding decorative boilerplate metadata or institutional sign-off footers.

18. **Minimal, Essential UI Copy Only (No Unnecessary Text or Clutter)**:
    - Remove any UI text, helper labels, status boxes, or descriptive captions that are not strictly required for the user to understand or operate the feature (e.g. redundant accountability notes, filler descriptions, or self-evident explanations).
    - Every piece of text shown in the interface must serve a direct, necessary functional purpose; omit anything non-essential to keep views clean and uncluttered.

19. **Build Verification Scope**:
    - It is NOT required to run `npm run build` for every small, isolated change in the project.
    - Reserve full build runs (`npm run build`) for major multi-module or multi-file changes, or when explicitly requested.

20. **Inline Button & Control Height Consistency**:
    - Whenever a button is paired or aligned inline beside a text input, dropdown, searchable select, calendar date picker, or other form control, the button MUST match the height of that adjacent control (`UmrButton` `size="md"`, `h-[42px]`, or matching the inline maximum height when compact controls are used).
    - Use the adjacent input/select height as the visual guide so the button never appears shorter or misaligned beside form fields.

21. **Searchable Select Inline Input Design**:
    - For searchable select / combobox controls, the main text field itself MUST serve directly as the search box — do NOT render a separate secondary search input inside the dropdown menu.
    - Focusing or typing directly into the control's text field opens the dropdown and filters options inline; on blur/close without a new selection, the field displays the currently selected option's label (or placeholder when empty).





/* Built-in reader: PDF.js viewer that remembers the page for each user. */
const config = window.READER;
const $ = (id) => document.getElementById(id);
const status = $('readerStatus');
const originalLink = $('openOriginal');

function fail(error) {
  console.error(error);
  status.hidden = false;
  status.textContent = 'This book could not be opened here. ';
  const link = document.createElement('a');
  link.href = config.bookUrl;
  link.textContent = 'Open it in the browser’s viewer';
  status.append(link);
}

/* Go back to the same page, sort and search in the library when the book was
   opened from there. Otherwise the link opens the library's first page. */
$('backToLibrary').addEventListener('click', (event) => {
  if (event.ctrlKey || event.metaKey || event.shiftKey || !document.referrer) return;
  const from = new URL(document.referrer);
  if (from.origin === location.origin && config.libraryUrls.includes(from.pathname)
      && history.length > 1) {
    event.preventDefault();
    history.back();
  }
});

async function start() {
  const base = new URL(config.pdfjsUrl, location.href).href;
  const pdfjs = await import(base + 'build/pdf.min.mjs');
  globalThis.pdfjsLib = pdfjs; // pdf_viewer.mjs expects this global
  const { EventBus, FindState, LinkTarget, PDFFindController, PDFLinkService, PDFViewer } =
    await import(base + 'web/pdf_viewer.mjs');
  pdfjs.GlobalWorkerOptions.workerSrc = base + 'build/pdf.worker.min.mjs';

  const eventBus = new EventBus();
  const linkService = new PDFLinkService({ eventBus, externalLinkTarget: LinkTarget.BLANK });
  const findController = new PDFFindController({ eventBus, linkService });
  const viewer = new PDFViewer({
    container: $('viewerContainer'), viewer: $('viewer'), eventBus, linkService, findController,
  });
  linkService.setViewer(viewer);

  const loading = pdfjs.getDocument({
    url: config.bookUrl,
    cMapUrl: base + 'cmaps/',
    standardFontDataUrl: base + 'standard_fonts/',
    wasmUrl: base + 'wasm/',
    iccUrl: base + 'iccs/',
  });
  loading.onPassword = (submit, reason) => {
    const password = prompt(
      reason === pdfjs.PasswordResponses.INCORRECT_PASSWORD
        ? 'Wrong password, try again:' : 'This book needs a password:'
    );
    if (password === null) {
      loading.destroy();
      fail(new Error('No password given'));
    } else {
      submit(password);
    }
  };

  /* ── Saving the page ── */
  function showNotSaved() {
    const link = document.createElement('a');
    link.href = config.readUrl;
    link.textContent = 'Reload to sign in';
    status.textContent = 'Your page isn’t being saved, you may be signed out. ';
    status.append(link);
    status.classList.add('notice');
    status.hidden = false;
  }

  let saved = null;
  let saveTimer;
  function save(initial = false) {
    clearTimeout(saveTimer);
    const page = viewer.currentPageNumber;
    if (page === saved) return;
    saved = page;
    const body = new URLSearchParams({
      filename: config.filename, page, pages: viewer.pagesCount, csrf_token: config.csrfToken,
    });
    if (initial) body.set('initial', '1'); // must not replace a page saved earlier
    fetch(config.progressUrl, {
      method: 'POST',
      keepalive: true, // finishes even if the tab is closing
      body,
    }).then((r) => {
      /* A signed-out session answers with a redirect to the login page. */
      if (r.ok && !r.redirected) {
        status.hidden = true;
      } else {
        saved = null;
        showNotSaved();
      }
    }, () => { saved = null; });
  }

  /* Pages can shift while their real sizes load, so until the reader does
     something, a page change is not theirs and must not be saved. */
  let moved = false;
  for (const type of ['wheel', 'touchstart', 'pointerdown', 'keydown']) {
    window.addEventListener(type, () => { moved = true; }, { capture: true, passive: true });
  }

  function showPage(page) {
    $('pageNumber').value = page;
    originalLink.href = `${config.bookUrl}#page=${page}`;
    $('prevPage').disabled = page <= 1;
    $('nextPage').disabled = page >= viewer.pagesCount;
  }

  eventBus.on('pagesinit', () => {
    status.hidden = true;
    const first = Math.min(config.startPage, viewer.pagesCount);
    viewer.currentScaleValue = 'auto';
    viewer.currentPageNumber = first;
    $('pageNumber').max = viewer.pagesCount;
    $('pageCount').textContent = `of ${viewer.pagesCount}`;
    showPage(first);
    save(true);
    viewer.pagesPromise.then(() => {
      if (!moved) viewer.currentPageNumber = first;
    });
  });
  eventBus.on('pagechanging', ({ pageNumber }) => {
    showPage(pageNumber);
    if (!moved) return;
    clearTimeout(saveTimer);
    saveTimer = setTimeout(() => save(), 1000);
  });
  document.addEventListener('visibilitychange', () => {
    if (document.hidden && moved && viewer.pagesCount) save();
  });

  /* ── Controls ── */
  $('prevPage').onclick = () => viewer.previousPage();
  $('nextPage').onclick = () => viewer.nextPage();
  $('zoomIn').onclick = () => viewer.increaseScale();
  $('zoomOut').onclick = () => viewer.decreaseScale();
  $('zoomFit').onclick = () => { viewer.currentScaleValue = 'auto'; };
  $('pageNumber').onchange = (event) => {
    const page = Math.round(Number(event.target.value));
    if (page >= 1 && page <= viewer.pagesCount) viewer.currentPageNumber = page;
    else event.target.value = viewer.currentPageNumber;
  };
  window.addEventListener('resize', () => {
    if (viewer.currentScaleValue === 'auto') viewer.currentScaleValue = 'auto';
  });

  const findInput = $('findInput');
  let lastQuery = '';
  findInput.addEventListener('keydown', (event) => {
    if (event.key !== 'Enter') return;
    const query = findInput.value;
    eventBus.dispatch('find', {
      source: findInput,
      type: query === lastQuery ? 'again' : '',
      query,
      caseSensitive: false,
      entireWord: false,
      highlightAll: true,
      findPrevious: event.shiftKey,
      matchDiacritics: false,
    });
    lastQuery = query;
  });
  eventBus.on('updatefindcontrolstate', ({ state }) => {
    const missing = state === FindState.NOT_FOUND;
    findInput.classList.toggle('not-found', missing);
    findInput.title = missing ? 'Not found' : '';
  });

  document.addEventListener('keydown', (event) => {
    /* The browser's own find only sees the pages drawn so far. */
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'f') {
      event.preventDefault();
      findInput.focus();
      findInput.select();
      return;
    }
    if (event.target.matches('input, textarea, select') || event.ctrlKey || event.metaKey || event.altKey) return;
    if (event.key === 'ArrowLeft') viewer.previousPage();
    if (event.key === 'ArrowRight') viewer.nextPage();
  });

  const book = await loading.promise;
  linkService.setDocument(book);
  viewer.setDocument(book);
  $('viewerContainer').focus();
}

start().catch(fail);

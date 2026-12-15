
document.addEventListener('DOMContentLoaded', function(){
  document.querySelectorAll('.site-header').forEach(function(header){
    const toggle = header.querySelector('.mobile-toggle');
    const nav = toggle && document.getElementById(toggle.getAttribute('aria-controls'));
    if(!nav || !header.contains(nav)) return;

    const compact = window.matchMedia('(max-width: 1100px)');
    function setOpen(open, returnFocus){
      nav.classList.toggle('open', open);
      toggle.setAttribute('aria-expanded', String(open));
      if(returnFocus) toggle.focus();
    }

    header.classList.add('nav-ready');
    toggle.addEventListener('click', function(){
      setOpen(!nav.classList.contains('open'), false);
    });
    header.addEventListener('keydown', function(event){
      if(event.key === 'Escape' && nav.classList.contains('open')){
        event.preventDefault();
        setOpen(false, true);
      }
    });
    document.addEventListener('click', function(event){
      if(nav.classList.contains('open') && !header.contains(event.target)) setOpen(false, false);
    });
    nav.addEventListener('click', function(event){
      if(compact.matches && event.target.closest('a[href]')) setOpen(false, false);
    });
    window.addEventListener('pageshow', function(event){
      if(event.persisted) setOpen(false, false);
    });
    compact.addEventListener('change', function(){ setOpen(false, false); });
  });

  document.querySelectorAll('[data-mailto-form]').forEach(function(form){
    form.addEventListener('submit', function(e){
      e.preventDefault();
      const data = new FormData(form);
      const name = encodeURIComponent(data.get('name') || '');
      const email = encodeURIComponent(data.get('email') || '');
      const org = encodeURIComponent(data.get('organisation') || '');
      const topic = encodeURIComponent(data.get('topic') || '');
      const msg = encodeURIComponent(data.get('message') || '');
      const subject = encodeURIComponent('Actions On Cyber enquiry');
      const body = `Name: ${name}%0AEmail: ${email}%0AOrganisation: ${org}%0ATopic: ${topic}%0A%0AMessage:%0A${msg}`;
      window.location.href = `mailto:hello@actionsoncyber.com?subject=${subject}&body=${body}`;
    });
  });
});

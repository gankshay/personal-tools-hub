const filters = document.querySelectorAll('.filter');
const cards = document.querySelectorAll('.tool-card');

filters.forEach((button) => {
  button.addEventListener('click', () => {
    const filter = button.dataset.filter;
    filters.forEach((item) => item.classList.toggle('is-active', item === button));
    cards.forEach((card) => card.classList.toggle('is-hidden', filter !== 'all' && card.dataset.category !== filter));
  });
});

lucide.createIcons({ attrs: { 'stroke-width': 1.8 } });

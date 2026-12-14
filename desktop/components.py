"""Small accessible native components, populated only from service results."""

from tkinter import ttk

from .presentation import number


class MetricCards(ttk.Frame):
    def __init__(self, parent, titles):
        super().__init__(parent, style='Card.TFrame')
        self.cards, self.values, self.titles = [], [], []
        self.columns = None
        for title in titles:
            card = ttk.Frame(self, padding=(12, 12), style='Inset.TFrame')
            name = ttk.Label(card, text=title, style='InsetMuted.TLabel', wraplength=170)
            name.pack(anchor='w', fill='x')
            value = ttk.Label(card, text='—', style='Metric.TLabel')
            value.pack(anchor='w', pady=(5, 0))
            self.cards.append(card)
            self.values.append(value)
            self.titles.append(name)
        self.bind('<Configure>', self.arrange)
        self.arrange()

    def arrange(self, event=None):
        width = max(self.winfo_width(), 300)
        columns = len(self.cards) if width >= 740 else 2
        if columns != self.columns:
            self.columns = columns
            for index in range(len(self.cards)):
                self.columnconfigure(index, weight=1 if index < columns else 0, uniform='metrics' if index < columns else '')
            for index, card in enumerate(self.cards):
                card.grid(row=index // columns, column=index % columns, sticky='nsew', padx=(0, 8), pady=(0, 8))
        for name in self.titles:
            name.configure(wraplength=max(90, width // columns - 38))

    def set(self, values):
        for label, value in zip(self.values, values):
            label.configure(text=number(value))


class AnalysisResult(ttk.Frame):
    def __init__(self, parent):
        super().__init__(parent, style='Card.TFrame', padding=20)
        self.view = None
        self.phase = ttk.Label(self, style='Badge.TLabel')
        self.phase.pack(anchor='w', pady=(0, 10))
        self.title = ttk.Label(self, style='ResultTitle.TLabel', wraplength=820, justify='left')
        self.title.pack(fill='x')
        self.message = ttk.Label(self, style='Card.TLabel', wraplength=820, justify='left')
        self.message.pack(fill='x', pady=(8, 12))
        self.cards = MetricCards(self, ['Mẫu đã xử lý', 'Model dự đoán bình thường', 'Dự đoán cần xem xét', 'Chưa thể phân loại'])
        self.cards.pack(fill='x', pady=(0, 8))
        self.guidance = ttk.Label(self, style='Card.TLabel', wraplength=820, justify='left')
        self.guidance.pack(fill='x', pady=(0, 8))
        self.notices = ttk.Label(self, style='CardMuted.TLabel', wraplength=820, justify='left')
        self.notices.pack(fill='x')
        self.source = ttk.Label(self, style='CardMuted.TLabel', wraplength=820, justify='left')
        self.source.pack(fill='x', pady=(10, 0))
        self.bind('<Configure>', self.resize)

    def resize(self, event=None):
        width = max(240, self.winfo_width() - 44)
        for widget in (self.title, self.message, self.guidance, self.notices, self.source):
            widget.configure(wraplength=width)

    def set(self, view, colors):
        self.view = view
        self.phase.configure(text=view.phase, foreground=colors[view.tone])
        self.title.configure(text=view.heading, foreground=colors[view.tone])
        self.message.configure(text='\n\n'.join(filter(None, (view.message, view.label_check))))
        self.cards.set(view.metrics)
        self.guidance.configure(text='Bước tiếp theo: ' + view.guidance)
        self.notices.configure(text='\n'.join(view.notices))
        self.source.configure(text=view.source)

# Official firmware / Офіційні прошивки

Оригінальні файли належать Nikon Corporation. [Сторінка Nikon для 1.9](https://downloadcenter.nikonimglib.com/en/download/fw/604.html) зазначає обмеження на відтворення. Тому репозиторій містить посилання, SHA-256, розміри та перевірені дані про походження, але не розміщує копії BIN, декодованих образів або дампів.

- [1.9 — офіційна сторінка](https://downloadcenter.nikonimglib.com/en/download/fw/604.html).
- [1.8 — архів Nikon](https://download.nikonimglib.com/archive7/RcF1G00GlI3B07qhJhO19ghjfD60/firmware.bin). Стара [сторінка версії 1.8](https://downloadcenter.nikonimglib.com/en/download/fw/548.html) може бути недоступна.
- 1.7 — [оголошення Nikon від 16.04.2024](https://nij.nikon.com/news/support/2024/0416.html); [архівний індекс](https://www.touslesdrivers.com/index.php?v_code=78058&v_page=23). Отриману архівну копію звірено за внутрішніми сумами шести секцій, але не зі старим CDN Nikon.
- 1.6 — досліджена архівна копія; автентичність від джерела Nikon не встановлено незалежно. Не описується як підтверджений оригінал виробника.

Деталі в [manifest.json](manifest.json). Після самостійного завантаження відповідної версії власником камери можна локально перевірити файл:

```sh
python tools/prepare_analysis.py 1.8 /path/to/firmware.bin
```

Команда читає файл, звіряє розмір та SHA-256, створює тільки локальні аналітичні копії. Вони ігноруються Git. Не запускайте знайдені в мережі EXE і не встановлюйте аналітичні копії на камеру.

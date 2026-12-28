# scout-plugin-hello

Минимальный пример стороннего плагина для **Scout**.

## Установка и проверка

```bash
pip install -e ./examples/scout-plugin-hello
scout plugins list
scout plugins info hello
scout --dry-run nick johndoe
```

После установки Scout автоматически подхватывает плагин через `entry_points` (`scout.plugins`) без единой правки ядра.

"""Normalize decoded Packet Tracer XML for the local sample converter."""


def normalize_topology(root, digest, source):
    devices = []
    references = {}
    for index, engine in enumerate(root.findall("./NETWORK/DEVICES/DEVICE/ENGINE")):
        device_id = str(index + 1)
        references[str(index)] = device_id
        save_ref = engine.findtext("SAVE_REF_ID")
        if save_ref:
            if not save_ref.startswith("save-ref-id:") or save_ref in references:
                raise ValueError("invalid or duplicate Packet Tracer save reference")
            references[save_ref] = device_id
        devices.append({
            "id": device_id, "name": engine.findtext("NAME"),
            "model": engine.find("TYPE").get("model"),
            "boot_file": (engine.findtext("CURRENT_BOOT_FILE") or "").strip() or None,
        })
    links = []
    for cable in root.findall("./NETWORK/LINKS/LINK/CABLE"):
        ports = cable.findall("PORT")
        if len(ports) != 2:
            raise ValueError("expected two cable ports")
        links.append({
            "from_device": references[cable.findtext("FROM")], "from_port": ports[0].text,
            "to_device": references[cable.findtext("TO")], "to_port": ports[1].text,
        })
    return {"sha256": digest, "source": source, "devices": devices, "links": links}

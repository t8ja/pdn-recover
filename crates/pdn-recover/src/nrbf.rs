//! Fault-tolerant MS-NRBF (.NET BinaryFormatter) Reader, Deep-Cloning Synthesizer,
//! and SIMD-accelerated Raw Binary Blend-Mode Carver.

use crate::blend::BlendMode;
use memchr::memmem;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

pub const NRBF_HEADER_SIG: &[u8] =
    b"\x00\x01\x00\x00\x00\xff\xff\xff\xff\x01\x00\x00\x00\x00\x00\x00\x00";
pub const NRBF_HEADER_SHORT: &[u8] = b"\x00\x01\x00\x00\x00\xff\xff\xff\xff";

/// Additional type metadata attached to an NRBF class member or BinaryArray.
#[derive(Debug, Clone)]
pub enum TypeAddInfo {
    None,
    Primitive(u8),
    SystemClass(String),
    Class(String, i32),
}

/// Deserialized schema for an NRBF class record.
#[derive(Debug, Clone)]
pub struct ClassSchema {
    pub name: String,
    pub member_names: Vec<String>,
    pub binary_types: Vec<u8>,
    pub add_info: Vec<TypeAddInfo>,
    pub lib_id: Option<i32>,
}

/// Strongly-typed NRBF value node preserving exact binary fidelity for deep cloning.
#[derive(Debug, Clone)]
pub enum NrbfValue {
    Null,
    Bool(bool),
    Byte(u8),
    Char(char),
    Decimal(String),
    Double(f64),
    Int16(i16),
    Int32(i32),
    Int64(i64),
    SByte(i8),
    Single(f32),
    TimeSpan(i64),
    DateTime(u64),
    UInt16(u16),
    UInt32(u32),
    UInt64(u64),
    String(String),
    MemberRef(i32),
    TypedPrim { ptype: u8, value: Box<NrbfValue> },
    Class(NrbfClassObj),
    ByteArray(Vec<u8>),
    Array(Vec<NrbfValue>),
}

#[derive(Debug, Clone)]
pub struct NrbfClassObj {
    pub id: i32,
    pub class_name: String,
    pub fields: Vec<(String, NrbfValue)>,
}

impl NrbfClassObj {
    pub fn get(&self, name: &str) -> Option<&NrbfValue> {
        self.fields.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }
}

#[derive(Debug, Clone)]
pub enum RecordMeta {
    String,
    Class(ClassSchema),
    ArrPrim(u8),
    ArrObj,
    ArrStr,
    BinArr {
        arr_type: u8,
        lengths: Vec<i32>,
        lower_bounds: Option<Vec<i32>>,
        bt: u8,
        ainfo: TypeAddInfo,
    },
}

/// Layer metadata extracted from the NRBF object graph.
#[derive(Debug, Clone)]
pub struct NrbfLayerInfo {
    pub index: usize,
    pub name: String,
    pub visible: bool,
    pub opacity: u8,
    pub is_background: bool,
    pub blend_mode: Option<BlendMode>,
}

/// Minimal layer descriptor needed by the NRBF synthesizer.
#[derive(Debug, Clone)]
pub struct SynthLayerSpec {
    pub name: String,
    pub visible: bool,
    pub is_background: bool,
    pub opacity: u8,
    pub blend_mode: BlendMode,
}

/// Parsed reference template used to synthesize Paint.NET-compatible `.pdn` NRBF graphs.
#[derive(Debug, Clone)]
pub struct ReferenceTemplate {
    pub source_label: String,
    pub raw_xml_bytes: Vec<u8>,
    pub body_prefix: Vec<u8>,
    pub full_body_gzipped: bool,
    pub raw_nrbf_bytes: Vec<u8>,
    pub chunk_size: u32,
    pub width: u32,
    pub height: u32,
    pub memblock_count: usize,
    pub libraries: BTreeMap<i32, String>,
    pub schemas_by_name: HashMap<String, ClassSchema>,
    pub objects: HashMap<i32, NrbfValue>,
    pub object_meta: HashMap<i32, RecordMeta>,
    pub root_id: i32,
    pub blend_op_lib_id: Option<i32>,
    pub doc_obj: NrbfClassObj,
    pub layer_props_template: Option<NrbfClassObj>,
}

/// Locate the MS-NRBF `SerializedStreamHeader` within a `.pdn` body buffer.
pub fn find_nrbf_start(buf: &[u8], body_offset: usize) -> usize {
    if body_offset >= buf.len() {
        return buf.len();
    }
    let window_end = buf.len().min(body_offset + 64);
    let window = &buf[body_offset..window_end];
    if let Some(rel) = memmem::find(window, NRBF_HEADER_SIG) {
        return body_offset + rel;
    }
    if let Some(rel) = memmem::find(window, NRBF_HEADER_SHORT) {
        return body_offset + rel;
    }
    if body_offset + 3 < buf.len() && &buf[body_offset..body_offset + 3] == b"\x00\x01\x00" {
        return body_offset + 2;
    }
    body_offset
}

/// Fault-tolerant MS-NRBF reader preserving full record schemas and insertion order.
pub struct NrbfReader<'a> {
    buf: &'a [u8],
    pub pos: usize,
    pub schemas: HashMap<i32, ClassSchema>,
    pub objects: HashMap<i32, NrbfValue>,
    pub object_order: Vec<i32>,
    pub object_meta: HashMap<i32, RecordMeta>,
    pub libraries: BTreeMap<i32, String>,
    pub root_id: i32,
    pub message_end_offset: Option<usize>,
    pub ok: bool,
    pub error: String,
    pub error_offset: Option<usize>,
}

impl<'a> NrbfReader<'a> {
    pub fn new(buf: &'a [u8], start_offset: usize) -> Self {
        Self {
            buf,
            pos: start_offset,
            schemas: HashMap::new(),
            objects: HashMap::new(),
            object_order: Vec::new(),
            object_meta: HashMap::new(),
            libraries: BTreeMap::new(),
            root_id: -1,
            message_end_offset: None,
            ok: false,
            error: String::new(),
            error_offset: None,
        }
    }

    fn record_object(&mut self, id: i32, val: NrbfValue, meta: RecordMeta) {
        if !self.objects.contains_key(&id) {
            self.object_order.push(id);
        }
        self.objects.insert(id, val);
        self.object_meta.insert(id, meta);
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self
            .pos
            .checked_add(n)
            .map(|e| e > self.buf.len())
            .unwrap_or(true)
        {
            return Err(format!("Unexpected EOF at 0x{:X} (needed {n}B)", self.pos));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, String> {
        if self.pos >= self.buf.len() {
            return Err(format!("Unexpected EOF at 0x{:X}", self.pos));
        }
        let v = self.buf[self.pos];
        self.pos += 1;
        Ok(v)
    }

    fn i32(&mut self) -> Result<i32, String> {
        let b = self.read_bytes(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_7bit_int(&mut self) -> Result<usize, String> {
        let mut val: u32 = 0;
        let mut shift: u32 = 0;
        for _ in 0..5 {
            let b = self.u8()?;
            val |= ((b & 0x7F) as u32) << shift;
            if (b & 0x80) == 0 {
                return Ok(val as usize);
            }
            shift += 7;
        }
        Err(format!("Malformed 7-bit length at 0x{:X}", self.pos))
    }

    fn read_lpstring(&mut self) -> Result<String, String> {
        let len = self.read_7bit_int()?;
        if self
            .pos
            .checked_add(len)
            .map(|e| e > self.buf.len())
            .unwrap_or(true)
        {
            return Err(format!("Invalid LPString length {len} at 0x{:X}", self.pos));
        }
        let raw = self.read_bytes(len)?;
        Ok(String::from_utf8_lossy(raw).into_owned())
    }

    fn read_primitive(&mut self, ptype: u8) -> Result<NrbfValue, String> {
        match ptype {
            1 => Ok(NrbfValue::Bool(self.u8()? != 0)),
            2 => Ok(NrbfValue::Byte(self.u8()?)),
            3 => {
                let b0 = self.u8()?;
                let s = if b0 < 0x80 {
                    String::from_utf8_lossy(&[b0]).into_owned()
                } else if (b0 & 0xE0) == 0xC0 {
                    let b1 = self.u8()?;
                    String::from_utf8_lossy(&[b0, b1]).into_owned()
                } else if (b0 & 0xF0) == 0xE0 {
                    let rest = self.read_bytes(2)?;
                    String::from_utf8_lossy(&[b0, rest[0], rest[1]]).into_owned()
                } else {
                    let rest = self.read_bytes(3)?;
                    String::from_utf8_lossy(&[b0, rest[0], rest[1], rest[2]]).into_owned()
                };
                Ok(NrbfValue::Char(s.chars().next().unwrap_or('\0')))
            }
            5 => Ok(NrbfValue::Decimal(self.read_lpstring()?)),
            6 => {
                let b = self.read_bytes(8)?;
                Ok(NrbfValue::Double(f64::from_le_bytes(b.try_into().unwrap())))
            }
            7 => {
                let b = self.read_bytes(2)?;
                Ok(NrbfValue::Int16(i16::from_le_bytes(b.try_into().unwrap())))
            }
            8 => Ok(NrbfValue::Int32(self.i32()?)),
            9 => {
                let b = self.read_bytes(8)?;
                Ok(NrbfValue::Int64(i64::from_le_bytes(b.try_into().unwrap())))
            }
            10 => Ok(NrbfValue::SByte(self.u8()? as i8)),
            11 => {
                let b = self.read_bytes(4)?;
                Ok(NrbfValue::Single(f32::from_le_bytes(b.try_into().unwrap())))
            }
            12 => {
                let b = self.read_bytes(8)?;
                Ok(NrbfValue::TimeSpan(i64::from_le_bytes(
                    b.try_into().unwrap(),
                )))
            }
            13 => {
                let b = self.read_bytes(8)?;
                Ok(NrbfValue::DateTime(u64::from_le_bytes(
                    b.try_into().unwrap(),
                )))
            }
            14 => {
                let b = self.read_bytes(2)?;
                Ok(NrbfValue::UInt16(u16::from_le_bytes(b.try_into().unwrap())))
            }
            15 => {
                let b = self.read_bytes(4)?;
                Ok(NrbfValue::UInt32(u32::from_le_bytes(b.try_into().unwrap())))
            }
            16 => {
                let b = self.read_bytes(8)?;
                Ok(NrbfValue::UInt64(u64::from_le_bytes(b.try_into().unwrap())))
            }
            17 => Ok(NrbfValue::Null),
            18 => Ok(NrbfValue::String(self.read_lpstring()?)),
            _ => Err(format!(
                "Unknown NRBF PrimitiveTypeEnum {ptype} at 0x{:X}",
                self.pos
            )),
        }
    }

    fn read_type_additional_info(&mut self, bt: u8) -> Result<TypeAddInfo, String> {
        match bt {
            0 | 7 => Ok(TypeAddInfo::Primitive(self.u8()?)),
            3 => Ok(TypeAddInfo::SystemClass(self.read_lpstring()?)),
            4 => {
                let cname = self.read_lpstring()?;
                let lid = self.i32()?;
                Ok(TypeAddInfo::Class(cname, lid))
            }
            _ => Ok(TypeAddInfo::None),
        }
    }

    fn read_class_values(&mut self, obj_id: i32, schema: ClassSchema) -> Result<NrbfValue, String> {
        // Reserve order slot before reading child members (matches Python dict insertion semantics)
        if !self.objects.contains_key(&obj_id) {
            self.object_order.push(obj_id);
        }
        let mut fields = Vec::with_capacity(schema.member_names.len());
        for i in 0..schema.member_names.len() {
            let mname = schema.member_names[i].clone();
            let bt = schema.binary_types[i];
            let val = if bt == 0 {
                match schema.add_info[i] {
                    TypeAddInfo::Primitive(pt) => self.read_primitive(pt)?,
                    _ => return Err(format!("Missing primitive type for member {mname}")),
                }
            } else {
                self.read_value_record()?
            };
            fields.push((mname, val));
        }
        let obj = NrbfClassObj {
            id: obj_id,
            class_name: schema.name.clone(),
            fields,
        };
        let wrapped = NrbfValue::Class(obj);
        self.objects.insert(obj_id, wrapped.clone());
        self.object_meta.insert(obj_id, RecordMeta::Class(schema));
        Ok(wrapped)
    }

    fn read_class_with_types(
        &mut self,
        has_library_id: bool,
        has_types: bool,
    ) -> Result<NrbfValue, String> {
        let obj_id = self.i32()?;
        let cname = self.read_lpstring()?;
        let mcount = self.i32()?;
        if !(0..=4096).contains(&mcount) {
            return Err(format!(
                "Implausible member count {mcount} for {cname} at 0x{:X}",
                self.pos
            ));
        }
        let mut mnames = Vec::with_capacity(mcount as usize);
        for _ in 0..mcount {
            mnames.push(self.read_lpstring()?);
        }
        let (btypes, ainfos) = if has_types {
            let mut btypes = Vec::with_capacity(mcount as usize);
            for _ in 0..mcount {
                btypes.push(self.u8()?);
            }
            let mut ainfos = Vec::with_capacity(mcount as usize);
            for &bt in &btypes {
                ainfos.push(self.read_type_additional_info(bt)?);
            }
            (btypes, ainfos)
        } else {
            (
                vec![2u8; mcount as usize],
                vec![TypeAddInfo::None; mcount as usize],
            )
        };
        let lib_id = if has_library_id {
            Some(self.i32()?)
        } else {
            None
        };
        let schema = ClassSchema {
            name: cname,
            member_names: mnames,
            binary_types: btypes,
            add_info: ainfos,
            lib_id,
        };
        self.schemas.insert(obj_id, schema.clone());
        self.read_class_values(obj_id, schema)
    }

    fn read_array_elements(&mut self, count: usize) -> Result<Vec<NrbfValue>, String> {
        let mut items = Vec::with_capacity(count.min(1024 * 1024));
        while items.len() < count {
            let rec_pos = self.pos;
            let rtype = self.u8()?;
            match rtype {
                0x0A => items.push(NrbfValue::Null),
                0x0D => {
                    let n = self.u8()? as usize;
                    for _ in 0..n {
                        items.push(NrbfValue::Null);
                    }
                }
                0x0E => {
                    let n = self.i32()?;
                    if n < 0 || (n as usize) > count - items.len() {
                        return Err(format!("Bad ObjectNullMultiple {n} at 0x{rec_pos:X}"));
                    }
                    for _ in 0..(n as usize) {
                        items.push(NrbfValue::Null);
                    }
                }
                0x0C => {
                    let lid = self.i32()?;
                    let lname = self.read_lpstring()?;
                    self.libraries.insert(lid, lname);
                }
                _ => {
                    self.pos = rec_pos;
                    items.push(self.read_value_record()?);
                }
            }
        }
        Ok(items)
    }

    fn read_value_record(&mut self) -> Result<NrbfValue, String> {
        loop {
            let rec_pos = self.pos;
            let rtype = self.u8()?;
            match rtype {
                0x0C => {
                    let lid = self.i32()?;
                    let lname = self.read_lpstring()?;
                    self.libraries.insert(lid, lname);
                }
                0x01 => {
                    let obj_id = self.i32()?;
                    let meta_id = self.i32()?;
                    let schema = self.schemas.get(&meta_id).cloned().ok_or_else(|| {
                        format!("Missing ClassSchema id {meta_id} at 0x{rec_pos:X}")
                    })?;
                    return self.read_class_values(obj_id, schema);
                }
                0x02 => return self.read_class_with_types(false, false),
                0x03 => return self.read_class_with_types(true, false),
                0x04 => return self.read_class_with_types(false, true),
                0x05 => return self.read_class_with_types(true, true),
                0x06 => {
                    let obj_id = self.i32()?;
                    let val = self.read_lpstring()?;
                    let wrapped = NrbfValue::String(val);
                    self.record_object(obj_id, wrapped.clone(), RecordMeta::String);
                    return Ok(wrapped);
                }
                0x07 => {
                    let obj_id = self.i32()?;
                    let arr_type = self.u8()?;
                    let rank = self.i32()?;
                    if !(1..=32).contains(&rank) {
                        return Err(format!("Invalid BinaryArray rank {rank} at 0x{rec_pos:X}"));
                    }
                    let mut lengths = Vec::with_capacity(rank as usize);
                    for _ in 0..rank {
                        lengths.push(self.i32()?);
                    }
                    let lower_bounds = if matches!(arr_type, 3..=5) {
                        let mut lb = Vec::with_capacity(rank as usize);
                        for _ in 0..rank {
                            lb.push(self.i32()?);
                        }
                        Some(lb)
                    } else {
                        None
                    };
                    let bt = self.u8()?;
                    let ainfo = self.read_type_additional_info(bt)?;
                    let mut total: usize = 1;
                    for &l in &lengths {
                        if l < 0 {
                            return Err(format!(
                                "Negative BinaryArray length {l} at 0x{rec_pos:X}"
                            ));
                        }
                        total = total
                            .checked_mul(l as usize)
                            .ok_or_else(|| format!("BinaryArray size overflow at 0x{rec_pos:X}"))?;
                    }
                    if total > 64 * 1024 * 1024 {
                        return Err(format!(
                            "Implausible BinaryArray size {total} at 0x{rec_pos:X}"
                        ));
                    }
                    let vals = if bt == 0 {
                        let pt = match ainfo {
                            TypeAddInfo::Primitive(p) => p,
                            _ => return Err("Missing primitive type in BinaryArray".into()),
                        };
                        let mut v = Vec::with_capacity(total);
                        for _ in 0..total {
                            v.push(self.read_primitive(pt)?);
                        }
                        v
                    } else {
                        self.read_array_elements(total)?
                    };
                    let wrapped = NrbfValue::Array(vals);
                    self.record_object(
                        obj_id,
                        wrapped.clone(),
                        RecordMeta::BinArr {
                            arr_type,
                            lengths,
                            lower_bounds,
                            bt,
                            ainfo,
                        },
                    );
                    return Ok(wrapped);
                }
                0x08 => {
                    let pt = self.u8()?;
                    let v = self.read_primitive(pt)?;
                    return Ok(NrbfValue::TypedPrim {
                        ptype: pt,
                        value: Box::new(v),
                    });
                }
                0x09 => return Ok(NrbfValue::MemberRef(self.i32()?)),
                0x0A => return Ok(NrbfValue::Null),
                0x0F => {
                    let obj_id = self.i32()?;
                    let length = self.i32()?;
                    let pt = self.u8()?;
                    if !(0..=64 * 1024 * 1024).contains(&length) {
                        return Err(format!(
                            "Implausible ArraySinglePrimitive length {length} at 0x{rec_pos:X}"
                        ));
                    }
                    if pt == 2 {
                        let data = self.read_bytes(length as usize)?.to_vec();
                        let wrapped = NrbfValue::ByteArray(data);
                        self.record_object(obj_id, wrapped.clone(), RecordMeta::ArrPrim(pt));
                        return Ok(wrapped);
                    }
                    let mut vals = Vec::with_capacity(length as usize);
                    for _ in 0..length {
                        vals.push(self.read_primitive(pt)?);
                    }
                    let wrapped = NrbfValue::Array(vals);
                    self.record_object(obj_id, wrapped.clone(), RecordMeta::ArrPrim(pt));
                    return Ok(wrapped);
                }
                0x10 => {
                    let obj_id = self.i32()?;
                    let length = self.i32()?;
                    if !(0..=1024 * 1024).contains(&length) {
                        return Err(format!(
                            "Implausible ArraySingleObject length {length} at 0x{rec_pos:X}"
                        ));
                    }
                    let vals = self.read_array_elements(length as usize)?;
                    let wrapped = NrbfValue::Array(vals);
                    self.record_object(obj_id, wrapped.clone(), RecordMeta::ArrObj);
                    return Ok(wrapped);
                }
                0x11 => {
                    let obj_id = self.i32()?;
                    let length = self.i32()?;
                    if !(0..=1024 * 1024).contains(&length) {
                        return Err(format!(
                            "Implausible ArraySingleString length {length} at 0x{rec_pos:X}"
                        ));
                    }
                    let vals = self.read_array_elements(length as usize)?;
                    let wrapped = NrbfValue::Array(vals);
                    self.record_object(obj_id, wrapped.clone(), RecordMeta::ArrStr);
                    return Ok(wrapped);
                }
                _ => {
                    return Err(format!(
                        "Unexpected NRBF record type 0x{rtype:02X} at 0x{rec_pos:X}"
                    ));
                }
            }
        }
    }

    pub fn parse(&mut self) -> bool {
        let res: Result<(), String> = (|| {
            let rtype = self.u8()?;
            if rtype != 0x00 {
                return Err(format!(
                    "Expected SerializedStreamHeader (0x00), got 0x{rtype:02X}"
                ));
            }
            self.root_id = self.i32()?;
            let _header_id = self.i32()?;
            let _major = self.i32()?;
            let _minor = self.i32()?;

            while self.pos < self.buf.len() {
                let rec_pos = self.pos;
                let rt = self.u8()?;
                if rt == 0x0B {
                    self.message_end_offset = Some(self.pos);
                    return Ok(());
                }
                self.pos = rec_pos;
                self.read_value_record()?;
            }
            Err("Reached EOF before NRBF MessageEnd (0x0B)".into())
        })();

        match res {
            Ok(()) => {
                self.ok = true;
                true
            }
            Err(e) => {
                self.error = e;
                self.error_offset = Some(self.pos);
                self.ok = false;
                false
            }
        }
    }

    pub fn resolve<'b>(&'b self, mut val: &'b NrbfValue) -> &'b NrbfValue {
        let mut seen = HashSet::new();
        loop {
            match val {
                NrbfValue::MemberRef(id) => {
                    if !seen.insert(*id) {
                        return &NrbfValue::Null;
                    }
                    match self.objects.get(id) {
                        Some(next) => val = next,
                        None => return &NrbfValue::Null,
                    }
                }
                NrbfValue::TypedPrim { value, .. } => val = value.as_ref(),
                _ => return val,
            }
        }
    }

    fn value_to_blend(&self, val: &NrbfValue) -> Option<BlendMode> {
        let v = self.resolve(val);
        match v {
            NrbfValue::Int32(i) => BlendMode::from_enum_i32(*i),
            NrbfValue::Byte(b) => BlendMode::from_enum_i32(*b as i32),
            NrbfValue::Int16(i) => BlendMode::from_enum_i32(*i as i32),
            NrbfValue::Int64(i) => BlendMode::from_enum_i32(*i as i32),
            NrbfValue::String(s) => BlendMode::from_name_str(s),
            NrbfValue::Class(c) => {
                if let Some(ev) = c.get("value__") {
                    if let Some(m) = self.value_to_blend(ev) {
                        return Some(m);
                    }
                }
                BlendMode::from_name_str(&c.class_name)
            }
            _ => None,
        }
    }

    fn collect_blend_candidates(
        &self,
        val: &NrbfValue,
        blend_op: &mut Option<BlendMode>,
        blend_mode: &mut Option<BlendMode>,
        depth: usize,
    ) {
        if depth > 4 {
            return;
        }
        let v = self.resolve(val);
        let NrbfValue::Class(c) = v else {
            return;
        };
        if c.class_name.contains("BlendOp") {
            if let Some(m) = self.value_to_blend(v) {
                *blend_op = Some(m);
            }
            return;
        }
        if c.class_name.contains("LayerBlendMode") {
            if let Some(m) = self.value_to_blend(v) {
                *blend_mode = Some(m);
            }
            return;
        }
        for (key, raw_val) in &c.fields {
            if key == "surface" || key == "Layer+properties" {
                continue;
            }
            let k_low = key.to_ascii_lowercase();
            if k_low.contains("blendop") {
                if let Some(m) = self.value_to_blend(raw_val) {
                    *blend_op = Some(m);
                }
            } else if k_low.contains("blendmode") {
                if let Some(m) = self.value_to_blend(raw_val) {
                    *blend_mode = Some(m);
                }
            } else if k_low.contains("prop") || k_low.contains("blend") {
                self.collect_blend_candidates(raw_val, blend_op, blend_mode, depth + 1);
            }
        }
    }

    fn resolve_layer_blend(&self, lobj: &NrbfClassObj) -> Option<BlendMode> {
        let mut bo = None;
        let mut bm = None;
        self.collect_blend_candidates(&NrbfValue::Class(lobj.clone()), &mut bo, &mut bm, 0);
        if let Some(m) = bo {
            if m != BlendMode::Normal {
                return Some(m);
            }
        }
        if let Some(m) = bm {
            if m != BlendMode::Normal {
                return Some(m);
            }
        }
        bo.or(bm)
    }

    /// Extract document dimensions, ordered layers (Engine A + schema-agnostic Engine B fallback),
    /// and deferred `PaintDotNet.MemoryBlock` lengths.
    pub fn extract_document_info(&self) -> (u32, u32, Vec<NrbfLayerInfo>, Vec<usize>) {
        let mut width: u32 = 0;
        let mut height: u32 = 0;
        let mut deferred_mb_lengths = Vec::new();

        for &id in &self.object_order {
            if let Some(NrbfValue::Class(c)) = self.objects.get(&id) {
                if c.class_name == "PaintDotNet.MemoryBlock" {
                    let length64 = val_to_i64(c.get("length64")).unwrap_or(0);
                    let has_parent = val_to_bool(c.get("hasParent")).unwrap_or(false);
                    let is_deferred = val_to_bool(c.get("deferred")).unwrap_or(true);
                    if length64 > 0 && !has_parent && is_deferred {
                        deferred_mb_lengths.push(length64 as usize);
                    }
                }
            }
        }

        let mut layer_objs: Vec<&NrbfClassObj> = Vec::new();
        if let Some(NrbfValue::Class(doc)) = self.objects.get(&self.root_id) {
            if doc.class_name == "PaintDotNet.Document" {
                width = val_to_i64(doc.get("width")).unwrap_or(0).max(0) as u32;
                height = val_to_i64(doc.get("height")).unwrap_or(0).max(0) as u32;

                if let Some(layers_ref) = doc.get("layers") {
                    if let NrbfValue::Class(ll) = self.resolve(layers_ref) {
                        let items_val = ll
                            .get("_items")
                            .or_else(|| ll.get("ArrayList+_items"))
                            .map(|v| self.resolve(v));
                        let declared_size =
                            val_to_i64(ll.get("_size").or_else(|| ll.get("ArrayList+_size")));
                        if let Some(NrbfValue::Array(items)) = items_val {
                            let limit = match declared_size {
                                Some(n) if n >= 0 => (n as usize).min(items.len()),
                                _ => items.len(),
                            };
                            for entry in &items[..limit] {
                                if let NrbfValue::Class(c) = self.resolve(entry) {
                                    if c.class_name == "PaintDotNet.BitmapLayer" {
                                        layer_objs.push(c);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Engine B fallback: scan all parsed BitmapLayer objects in stream order if LayerList was damaged
        if layer_objs.is_empty() {
            for &id in &self.object_order {
                if let Some(NrbfValue::Class(c)) = self.objects.get(&id) {
                    if c.class_name == "PaintDotNet.BitmapLayer" {
                        layer_objs.push(c);
                    }
                }
            }
        }

        let mut layers_info = Vec::with_capacity(layer_objs.len());
        for (idx, lobj) in layer_objs.iter().enumerate() {
            if width == 0 {
                width = val_to_i64(lobj.get("Layer+width").or_else(|| lobj.get("width")))
                    .unwrap_or(0)
                    .max(0) as u32;
            }
            if height == 0 {
                height = val_to_i64(lobj.get("Layer+height").or_else(|| lobj.get("height")))
                    .unwrap_or(0)
                    .max(0) as u32;
            }

            let mut name = format!("Layer {idx}");
            let mut visible = true;
            let mut opacity: u8 = 255;
            let mut is_background = idx == 0;

            if let Some(bp_val) = lobj.get("Layer+properties") {
                if let NrbfValue::Class(bp) = self.resolve(bp_val) {
                    if let Some(raw_name) = bp.get("name") {
                        if let NrbfValue::String(s) = self.resolve(raw_name) {
                            if !s.is_empty() {
                                name = s.clone();
                            }
                        }
                    }
                    if let Some(v) = val_to_bool(bp.get("visible")) {
                        visible = v;
                    }
                    if let Some(op) = val_to_i64(bp.get("opacity")) {
                        opacity = op.clamp(0, 255) as u8;
                    }
                    if let Some(bg) = val_to_bool(bp.get("isBackground")) {
                        is_background = bg;
                    }
                }
            }

            let blend_mode = self.resolve_layer_blend(lobj);
            layers_info.push(NrbfLayerInfo {
                index: idx,
                name,
                visible,
                opacity,
                is_background,
                blend_mode,
            });
        }

        (width, height, layers_info, deferred_mb_lengths)
    }
}

fn val_to_i64(v: Option<&NrbfValue>) -> Option<i64> {
    match v? {
        NrbfValue::Byte(x) => Some(*x as i64),
        NrbfValue::SByte(x) => Some(*x as i64),
        NrbfValue::Int16(x) => Some(*x as i64),
        NrbfValue::UInt16(x) => Some(*x as i64),
        NrbfValue::Int32(x) => Some(*x as i64),
        NrbfValue::UInt32(x) => Some(*x as i64),
        NrbfValue::Int64(x) => Some(*x),
        NrbfValue::UInt64(x) => Some(*x as i64),
        NrbfValue::TypedPrim { value, .. } => val_to_i64(Some(value.as_ref())),
        _ => None,
    }
}

fn val_to_bool(v: Option<&NrbfValue>) -> Option<bool> {
    match v? {
        NrbfValue::Bool(b) => Some(*b),
        NrbfValue::Byte(b) => Some(*b != 0),
        NrbfValue::Int32(i) => Some(*i != 0),
        NrbfValue::TypedPrim { value, .. } => val_to_bool(Some(value.as_ref())),
        _ => None,
    }
}

// =============================================================================
// Engine C: SIMD Raw Binary NRBF Blend-Mode Carver (Corrupt-NRBF Safe)
// =============================================================================

/// Carve Paint.NET blend modes directly from raw (possibly corrupted) NRBF bytes using SIMD search.
pub fn carve_blend_modes_binary(nrbf: &[u8]) -> Vec<BlendMode> {
    if nrbf.is_empty() {
        return Vec::new();
    }

    let marker = b"PaintDotNet.UserBlendOps+";
    let mut blend_id_to_mode: HashMap<i32, BlendMode> = HashMap::new();
    let mut blend_defs_in_order: Vec<(usize, BlendMode)> = Vec::new();

    // 1. Locate ClassWithMembersAndTypes (0x05) defining UserBlendOps+<Mode>BlendOp
    let mut pos = 0;
    while let Some(rel) = memmem::find(&nrbf[pos..], marker) {
        let idx = pos + rel;
        if idx >= 6 && nrbf[idx - 6] == 0x05 {
            let len_byte = nrbf[idx - 1];
            if (0x20..=0x45).contains(&len_byte) {
                let oid = i32::from_le_bytes(nrbf[idx - 5..idx - 1].try_into().unwrap());
                let name_start = idx + marker.len();
                let name_end = nrbf.len().min(name_start + 32);
                if let Some(op_rel) = memmem::find(&nrbf[name_start..name_end], b"BlendOp") {
                    let mode_bytes = &nrbf[name_start..name_start + op_rel + 7];
                    if let Ok(s) = std::str::from_utf8(mode_bytes) {
                        if let Some(mode) = BlendMode::from_name_str(s) {
                            blend_id_to_mode.insert(oid, mode);
                            blend_defs_in_order.push((idx - 6, mode));
                        }
                    }
                }
            }
        }
        pos = idx + 1;
    }

    // 2. Map ClassWithId (0x01) instances referencing any discovered blendOp schema ID
    let initial_ids: Vec<(i32, BlendMode)> =
        blend_id_to_mode.iter().map(|(&k, &v)| (k, v)).collect();
    for (meta_id, mode) in &initial_ids {
        let meta_b = meta_id.to_le_bytes();
        let mut p = 0;
        while let Some(rel) = memmem::find(&nrbf[p..], &meta_b) {
            let idx = p + rel;
            if idx >= 5 && nrbf[idx - 5] == 0x01 {
                let oid = i32::from_le_bytes(nrbf[idx - 4..idx].try_into().unwrap());
                if (1..=5_000_000).contains(&oid) {
                    blend_id_to_mode.insert(oid, *mode);
                }
            }
            p = idx + 1;
        }
    }

    let read_blend_val_at = |offset: usize| -> Option<BlendMode> {
        if offset >= nrbf.len() {
            return None;
        }
        let rt = nrbf[offset];
        if rt == 0x09 && offset + 5 <= nrbf.len() {
            let ref_id = i32::from_le_bytes(nrbf[offset + 1..offset + 5].try_into().unwrap());
            return blend_id_to_mode.get(&ref_id).copied();
        }
        if rt == 0x01 && offset + 9 <= nrbf.len() {
            let meta_id = i32::from_le_bytes(nrbf[offset + 5..offset + 9].try_into().unwrap());
            return blend_id_to_mode.get(&meta_id).copied();
        }
        if rt == 0x05 && offset + 64 <= nrbf.len() {
            let slice = &nrbf[offset..nrbf.len().min(offset + 80)];
            if let Some(rel) = memmem::find(slice, marker) {
                let name_start = rel + marker.len();
                if let Some(op_rel) = memmem::find(&slice[name_start..], b"BlendOp") {
                    if let Ok(s) = std::str::from_utf8(&slice[name_start..name_start + op_rel + 7])
                    {
                        return BlendMode::from_name_str(s);
                    }
                }
            }
        }
        None
    };

    let mut prop_hits: Vec<(usize, BlendMode)> = Vec::new();
    let blp_marker = b"PaintDotNet.BitmapLayer+BitmapLayerProperties";
    if let Some(blp_str_pos) = memmem::find(nrbf, blp_marker) {
        if blp_str_pos >= 6 && nrbf[blp_str_pos - 6] == 0x05 {
            let prop_meta_id =
                i32::from_le_bytes(nrbf[blp_str_pos - 5..blp_str_pos - 1].try_into().unwrap());
            let ubop_marker = b"PaintDotNet.UserBlendOp";
            let search_end = nrbf.len().min(blp_str_pos + 256);
            if let Some(rel) = memmem::find(&nrbf[blp_str_pos..search_end], ubop_marker) {
                let scan_base = blp_str_pos + rel + ubop_marker.len() + 4;
                for delta in 0..32 {
                    if let Some(cand) = read_blend_val_at(scan_base + delta) {
                        prop_hits.push((blp_str_pos - 6, cand));
                        break;
                    }
                }
            }

            let pm_bytes = prop_meta_id.to_le_bytes();
            let mut p = blp_str_pos + blp_marker.len();
            while let Some(rel) = memmem::find(&nrbf[p..], &pm_bytes) {
                let idx = p + rel;
                if idx >= 5 && nrbf[idx - 5] == 0x01 {
                    if let Some(cand) = read_blend_val_at(idx + 4) {
                        prop_hits.push((idx - 5, cand));
                    }
                }
                p = idx + 1;
            }
        }
    }

    if !prop_hits.is_empty() {
        prop_hits.sort_by_key(|&(off, _)| off);
        return prop_hits.into_iter().map(|(_, m)| m).collect();
    }

    let mut all_op_hits = blend_defs_in_order;
    for (&meta_id, &mode) in &blend_id_to_mode {
        let meta_b = meta_id.to_le_bytes();
        let mut p = 0;
        while let Some(rel) = memmem::find(&nrbf[p..], &meta_b) {
            let idx = p + rel;
            if idx >= 5 && nrbf[idx - 5] == 0x01 {
                all_op_hits.push((idx - 5, mode));
            }
            p = idx + 1;
        }
    }
    all_op_hits.sort_by_key(|&(off, _)| off);
    all_op_hits.into_iter().map(|(_, m)| m).collect()
}

// =============================================================================
// Deep-Cloning MS-NRBF Synthesizer (Paint.NET 3.5.11 / 4.x / 5.x Compatible)
// =============================================================================

fn write_7bit_int(out: &mut Vec<u8>, mut n: usize) {
    loop {
        let b = (n & 0x7F) as u8;
        n >>= 7;
        if n != 0 {
            out.push(b | 0x80);
        } else {
            out.push(b);
            return;
        }
    }
}

fn write_lpstr(out: &mut Vec<u8>, s: &str) {
    let raw = s.as_bytes();
    write_7bit_int(out, raw.len());
    out.extend_from_slice(raw);
}

fn write_primitive(out: &mut Vec<u8>, ptype: u8, val: Option<&NrbfValue>) {
    match ptype {
        1 => out.push(if val_to_bool(val).unwrap_or(false) {
            1
        } else {
            0
        }),
        2 => out.push((val_to_i64(val).unwrap_or(0) & 0xFF) as u8),
        3 => {
            if let Some(NrbfValue::Char(ch)) = val {
                let mut tmp = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
            } else {
                out.push(0);
            }
        }
        5 | 18 => {
            let s = match val {
                Some(NrbfValue::String(s)) | Some(NrbfValue::Decimal(s)) => s.as_str(),
                _ => "",
            };
            write_lpstr(out, s);
        }
        6 => {
            let f = match val {
                Some(NrbfValue::Double(d)) => *d,
                Some(NrbfValue::Single(s)) => *s as f64,
                _ => val_to_i64(val).unwrap_or(0) as f64,
            };
            out.extend_from_slice(&f.to_le_bytes());
        }
        7 => out.extend_from_slice(&(val_to_i64(val).unwrap_or(0) as i16).to_le_bytes()),
        8 => out.extend_from_slice(&(val_to_i64(val).unwrap_or(0) as i32).to_le_bytes()),
        9 | 12 => out.extend_from_slice(&val_to_i64(val).unwrap_or(0).to_le_bytes()),
        10 => out.push(val_to_i64(val).unwrap_or(0) as i8 as u8),
        11 => {
            let f = match val {
                Some(NrbfValue::Single(s)) => *s,
                Some(NrbfValue::Double(d)) => *d as f32,
                _ => val_to_i64(val).unwrap_or(0) as f32,
            };
            out.extend_from_slice(&f.to_le_bytes());
        }
        13 | 16 => {
            let u = match val {
                Some(NrbfValue::DateTime(v)) | Some(NrbfValue::UInt64(v)) => *v,
                _ => val_to_i64(val).unwrap_or(0) as u64,
            };
            out.extend_from_slice(&u.to_le_bytes());
        }
        14 => out.extend_from_slice(&(val_to_i64(val).unwrap_or(0) as u16).to_le_bytes()),
        15 => out.extend_from_slice(&(val_to_i64(val).unwrap_or(0) as u32).to_le_bytes()),
        _ => out.push(0),
    }
}

/// Build a [`ReferenceTemplate`] from raw MS-NRBF bytes.
#[allow(clippy::too_many_arguments)]
pub fn build_template_from_nrbf(
    raw_nrbf_bytes: Vec<u8>,
    body_prefix: Vec<u8>,
    chunk_size: u32,
    full_body_gzipped: bool,
    source_label: String,
    raw_xml_bytes: Vec<u8>,
    xml_width: u32,
    xml_height: u32,
) -> anyhow::Result<ReferenceTemplate> {
    let mut reader = NrbfReader::new(&raw_nrbf_bytes, 0);
    if !reader.parse() {
        anyhow::bail!(
            "Template NRBF failed at 0x{:X}: {}",
            reader.error_offset.unwrap_or(0),
            reader.error
        );
    }

    let mut by_name: HashMap<String, ClassSchema> = HashMap::new();
    let mut blend_lib: Option<i32> = None;
    for sc in reader.schemas.values() {
        by_name.entry(sc.name.clone()).or_insert_with(|| sc.clone());
        if sc.name.contains("UserBlendOps+") && sc.lib_id.is_some() {
            blend_lib = sc.lib_id;
        }
    }

    if blend_lib.is_none() {
        if let Some(blp) = by_name.get("PaintDotNet.BitmapLayer+BitmapLayerProperties") {
            for (bt, ai) in blp.binary_types.iter().zip(blp.add_info.iter()) {
                if *bt == 4 {
                    if let TypeAddInfo::Class(name, lid) = ai {
                        if name.contains("BlendOp") {
                            blend_lib = Some(*lid);
                            break;
                        }
                    }
                }
            }
        }
    }
    if blend_lib.is_none() {
        if let Some(surf) = by_name.get("PaintDotNet.Surface") {
            blend_lib = surf.lib_id;
        }
    }

    let doc_obj = match reader.objects.get(&reader.root_id) {
        Some(NrbfValue::Class(c)) => c.clone(),
        _ => anyhow::bail!("Template root object is not a PaintDotNet.Document"),
    };

    let mut layer_props_template = None;
    for &id in &reader.object_order {
        if let Some(NrbfValue::Class(c)) = reader.objects.get(&id) {
            if c.class_name == "PaintDotNet.Layer+LayerProperties" {
                layer_props_template = Some(c.clone());
                break;
            }
        }
    }

    let (w, h, _, mb_lens) = reader.extract_document_info();
    let libraries = reader.libraries;
    let objects = reader.objects;
    let object_meta = reader.object_meta;
    let root_id = reader.root_id;

    Ok(ReferenceTemplate {
        source_label,
        raw_xml_bytes,
        body_prefix,
        full_body_gzipped,
        raw_nrbf_bytes,
        chunk_size,
        width: if w > 0 { w } else { xml_width },
        height: if h > 0 { h } else { xml_height },
        memblock_count: mb_lens.len().max(1),
        libraries,
        schemas_by_name: by_name,
        objects,
        object_meta,
        root_id,
        blend_op_lib_id: blend_lib,
        doc_obj,
        layer_props_template,
    })
}

struct SynthState<'a> {
    tpl: &'a ReferenceTemplate,
    buf: Vec<u8>,
    next_obj_id: i32,
    next_inline_id: i32,
    lib_map: HashMap<i32, i32>,
    defined_schemas: HashMap<String, i32>,
    clone_queue: VecDeque<(i32, i32)>,
}

impl<'a> SynthState<'a> {
    fn alloc_id(&mut self) -> i32 {
        let id = self.next_obj_id;
        self.next_obj_id += 1;
        id
    }

    fn alloc_inline_id(&mut self) -> i32 {
        let id = self.next_inline_id;
        self.next_inline_id -= 1;
        id
    }

    fn write_ref(&mut self, ref_id: i32) {
        self.buf.push(0x09);
        self.buf.extend_from_slice(&ref_id.to_le_bytes());
    }

    fn write_class_header(&mut self, obj_id: i32, sc: &ClassSchema, is_inline: bool) {
        if !is_inline {
            if let Some(&existing_id) = self.defined_schemas.get(&sc.name) {
                self.buf.push(0x01);
                self.buf.extend_from_slice(&obj_id.to_le_bytes());
                self.buf.extend_from_slice(&existing_id.to_le_bytes());
                return;
            }
            if obj_id > 0 {
                self.defined_schemas.insert(sc.name.clone(), obj_id);
            }
        }
        let mapped_lib = sc.lib_id.and_then(|lid| self.lib_map.get(&lid).copied());
        self.buf
            .push(if mapped_lib.is_none() { 0x04 } else { 0x05 });
        self.buf.extend_from_slice(&obj_id.to_le_bytes());
        write_lpstr(&mut self.buf, &sc.name);
        self.buf
            .extend_from_slice(&(sc.member_names.len() as i32).to_le_bytes());
        for mn in &sc.member_names {
            write_lpstr(&mut self.buf, mn);
        }
        for &bt in &sc.binary_types {
            self.buf.push(bt);
        }
        for (&bt, ai) in sc.binary_types.iter().zip(sc.add_info.iter()) {
            match (bt, ai) {
                (0 | 7, TypeAddInfo::Primitive(p)) => self.buf.push(*p),
                (3, TypeAddInfo::SystemClass(s)) => write_lpstr(&mut self.buf, s),
                (4, TypeAddInfo::Class(s, lid)) => {
                    write_lpstr(&mut self.buf, s);
                    let mapped = self.lib_map.get(lid).copied().unwrap_or(*lid);
                    self.buf.extend_from_slice(&mapped.to_le_bytes());
                }
                _ => {}
            }
        }
        if let Some(ml) = mapped_lib {
            self.buf.extend_from_slice(&ml.to_le_bytes());
        }
    }

    fn write_cloned_member(&mut self, val: Option<&NrbfValue>, scope_map: &mut HashMap<i32, i32>) {
        match val {
            None | Some(NrbfValue::Null) => self.buf.push(0x0A),
            Some(NrbfValue::MemberRef(old_id)) => {
                let new_id = if let Some(&existing) = scope_map.get(old_id) {
                    existing
                } else {
                    let nid = self.alloc_id();
                    scope_map.insert(*old_id, nid);
                    self.clone_queue.push_back((*old_id, nid));
                    nid
                };
                self.write_ref(new_id);
            }
            Some(NrbfValue::TypedPrim { ptype, value }) => {
                self.buf.push(0x08);
                self.buf.push(*ptype);
                write_primitive(&mut self.buf, *ptype, Some(value.as_ref()));
            }
            Some(NrbfValue::String(s)) => {
                let nid = self.alloc_id();
                self.buf.push(0x06);
                self.buf.extend_from_slice(&nid.to_le_bytes());
                write_lpstr(&mut self.buf, s);
            }
            Some(NrbfValue::Class(c)) => {
                let old_id = c.id;
                if let Some(RecordMeta::Class(sc)) = self.tpl.object_meta.get(&old_id) {
                    let is_inline = old_id < 0;
                    let nid = if is_inline {
                        self.alloc_inline_id()
                    } else {
                        self.alloc_id()
                    };
                    self.write_class_header(nid, sc, is_inline);
                    for i in 0..sc.member_names.len() {
                        let mn = &sc.member_names[i];
                        let bt = sc.binary_types[i];
                        if bt == 0 {
                            if let TypeAddInfo::Primitive(pt) = sc.add_info[i] {
                                write_primitive(&mut self.buf, pt, c.get(mn));
                            }
                        } else {
                            self.write_cloned_member(c.get(mn), scope_map);
                        }
                    }
                } else {
                    self.buf.push(0x0A);
                }
            }
            _ => self.buf.push(0x0A),
        }
    }

    fn drain_clone_queue(&mut self, scope_map: &mut HashMap<i32, i32>) {
        while let Some((old_id, new_id)) = self.clone_queue.pop_front() {
            let Some(meta) = self.tpl.object_meta.get(&old_id) else {
                continue;
            };
            let Some(obj) = self.tpl.objects.get(&old_id) else {
                continue;
            };
            match (meta, obj) {
                (RecordMeta::String, NrbfValue::String(s)) => {
                    self.buf.push(0x06);
                    self.buf.extend_from_slice(&new_id.to_le_bytes());
                    write_lpstr(&mut self.buf, s);
                }
                (RecordMeta::Class(sc), NrbfValue::Class(c)) => {
                    self.write_class_header(new_id, sc, false);
                    for i in 0..sc.member_names.len() {
                        let mn = &sc.member_names[i];
                        let bt = sc.binary_types[i];
                        if bt == 0 {
                            if let TypeAddInfo::Primitive(pt) = sc.add_info[i] {
                                write_primitive(&mut self.buf, pt, c.get(mn));
                            }
                        } else {
                            self.write_cloned_member(c.get(mn), scope_map);
                        }
                    }
                }
                (RecordMeta::ArrPrim(2), NrbfValue::ByteArray(bytes)) => {
                    self.buf.push(0x0F);
                    self.buf.extend_from_slice(&new_id.to_le_bytes());
                    self.buf
                        .extend_from_slice(&(bytes.len() as i32).to_le_bytes());
                    self.buf.push(2);
                    self.buf.extend_from_slice(bytes);
                }
                (RecordMeta::ArrPrim(pt), NrbfValue::Array(elems)) => {
                    self.buf.push(0x0F);
                    self.buf.extend_from_slice(&new_id.to_le_bytes());
                    self.buf
                        .extend_from_slice(&(elems.len() as i32).to_le_bytes());
                    self.buf.push(*pt);
                    for elem in elems {
                        write_primitive(&mut self.buf, *pt, Some(elem));
                    }
                }
                (RecordMeta::ArrObj, NrbfValue::Array(elems)) => {
                    self.buf.push(0x10);
                    self.buf.extend_from_slice(&new_id.to_le_bytes());
                    self.buf
                        .extend_from_slice(&(elems.len() as i32).to_le_bytes());
                    for elem in elems {
                        self.write_cloned_member(Some(elem), scope_map);
                    }
                }
                (RecordMeta::ArrStr, NrbfValue::Array(elems)) => {
                    self.buf.push(0x11);
                    self.buf.extend_from_slice(&new_id.to_le_bytes());
                    self.buf
                        .extend_from_slice(&(elems.len() as i32).to_le_bytes());
                    for elem in elems {
                        self.write_cloned_member(Some(elem), scope_map);
                    }
                }
                (
                    RecordMeta::BinArr {
                        arr_type,
                        lengths,
                        lower_bounds,
                        bt,
                        ainfo,
                    },
                    NrbfValue::Array(elems),
                ) => {
                    self.buf.push(0x07);
                    self.buf.extend_from_slice(&new_id.to_le_bytes());
                    self.buf.push(*arr_type);
                    self.buf
                        .extend_from_slice(&(lengths.len() as i32).to_le_bytes());
                    for &l in lengths {
                        self.buf.extend_from_slice(&l.to_le_bytes());
                    }
                    if let Some(lbs) = lower_bounds {
                        for &lb in lbs {
                            self.buf.extend_from_slice(&lb.to_le_bytes());
                        }
                    }
                    self.buf.push(*bt);
                    match (*bt, ainfo) {
                        (0 | 7, TypeAddInfo::Primitive(p)) => self.buf.push(*p),
                        (3, TypeAddInfo::SystemClass(s)) => write_lpstr(&mut self.buf, s),
                        (4, TypeAddInfo::Class(s, lid)) => {
                            write_lpstr(&mut self.buf, s);
                            let mapped = self.lib_map.get(lid).copied().unwrap_or(*lid);
                            self.buf.extend_from_slice(&mapped.to_le_bytes());
                        }
                        _ => {}
                    }
                    if *bt == 0 {
                        if let TypeAddInfo::Primitive(pt) = ainfo {
                            for elem in elems {
                                write_primitive(&mut self.buf, *pt, Some(elem));
                            }
                        }
                    } else {
                        for elem in elems {
                            self.write_cloned_member(Some(elem), scope_map);
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

/// Synthesize a clean, Paint.NET-compatible MS-NRBF metadata graph from a [`ReferenceTemplate`].
pub fn synthesize_nrbf_from_template(
    width: u32,
    height: u32,
    layers: &[SynthLayerSpec],
    tpl: &ReferenceTemplate,
) -> anyhow::Result<Vec<u8>> {
    let mut st = SynthState {
        tpl,
        buf: Vec::with_capacity(4096 + layers.len() * 512),
        next_obj_id: 1,
        next_inline_id: -1,
        lib_map: HashMap::new(),
        defined_schemas: HashMap::new(),
        clone_queue: VecDeque::new(),
    };

    let doc_id = st.alloc_id();
    for &old_lid in tpl.libraries.keys() {
        let new_lid = st.alloc_id();
        st.lib_map.insert(old_lid, new_lid);
    }

    let layer_list_id = st.alloc_id();
    let items_arr_id = st.alloc_id();

    struct LayerIds {
        layer: i32,
        bmp_props: i32,
        blend_op: i32,
        base_props: i32,
        name_str: i32,
        surface: i32,
        memblock: i32,
    }
    let mut layer_ids = Vec::with_capacity(layers.len());
    for _ in layers {
        layer_ids.push(LayerIds {
            layer: st.alloc_id(),
            bmp_props: st.alloc_id(),
            blend_op: st.alloc_id(),
            base_props: st.alloc_id(),
            name_str: st.alloc_id(),
            surface: st.alloc_id(),
            memblock: st.alloc_id(),
        });
    }

    // 0x00 SerializedStreamHeader
    st.buf.push(0x00);
    st.buf.extend_from_slice(&doc_id.to_le_bytes());
    st.buf.extend_from_slice(&(-1i32).to_le_bytes());
    st.buf.extend_from_slice(&1i32.to_le_bytes());
    st.buf.extend_from_slice(&0i32.to_le_bytes());

    // 0x0C BinaryLibrary records
    for (&old_lid, lib_name) in &tpl.libraries {
        st.buf.push(0x0C);
        st.buf
            .extend_from_slice(&st.lib_map[&old_lid].to_le_bytes());
        write_lpstr(&mut st.buf, lib_name);
    }

    // Root PaintDotNet.Document
    let doc_sc = tpl
        .schemas_by_name
        .get("PaintDotNet.Document")
        .ok_or_else(|| anyhow::anyhow!("Template missing PaintDotNet.Document schema"))?;
    let mut doc_scope = HashMap::new();
    doc_scope.insert(tpl.root_id, doc_id);

    st.write_class_header(doc_id, doc_sc, false);
    for i in 0..doc_sc.member_names.len() {
        let mn = &doc_sc.member_names[i];
        let bt = doc_sc.binary_types[i];
        let pt = match doc_sc.add_info[i] {
            TypeAddInfo::Primitive(p) => p,
            _ => 0,
        };
        if mn == "width" {
            write_primitive(&mut st.buf, pt, Some(&NrbfValue::Int32(width as i32)));
        } else if mn == "height" {
            write_primitive(&mut st.buf, pt, Some(&NrbfValue::Int32(height as i32)));
        } else if mn == "layers" {
            st.write_ref(layer_list_id);
        } else if bt == 0 {
            write_primitive(&mut st.buf, pt, tpl.doc_obj.get(mn));
        } else {
            st.write_cloned_member(tpl.doc_obj.get(mn), &mut doc_scope);
        }
    }
    st.drain_clone_queue(&mut doc_scope);

    // PaintDotNet.LayerList
    let ll_sc = tpl
        .schemas_by_name
        .get("PaintDotNet.LayerList")
        .ok_or_else(|| anyhow::anyhow!("Template missing PaintDotNet.LayerList schema"))?;
    st.write_class_header(layer_list_id, ll_sc, false);
    for i in 0..ll_sc.member_names.len() {
        let mn = &ll_sc.member_names[i];
        let bt = ll_sc.binary_types[i];
        let pt = match ll_sc.add_info[i] {
            TypeAddInfo::Primitive(p) => p,
            _ => 0,
        };
        if mn == "parent" {
            st.write_ref(doc_id);
        } else if mn.ends_with("_items") {
            st.write_ref(items_arr_id);
        } else if mn.ends_with("_size") || mn.ends_with("_version") {
            write_primitive(
                &mut st.buf,
                pt,
                Some(&NrbfValue::Int32(layers.len() as i32)),
            );
        } else if bt == 0 {
            write_primitive(&mut st.buf, pt, None);
        } else {
            st.buf.push(0x0A);
        }
    }

    // 0x10 ArraySingleObject for layers._items
    st.buf.push(0x10);
    st.buf.extend_from_slice(&items_arr_id.to_le_bytes());
    st.buf
        .extend_from_slice(&(layers.len() as i32).to_le_bytes());
    for ids in &layer_ids {
        st.write_ref(ids.layer);
    }

    let bl_sc = tpl
        .schemas_by_name
        .get("PaintDotNet.BitmapLayer")
        .ok_or_else(|| anyhow::anyhow!("Template missing PaintDotNet.BitmapLayer schema"))?;
    let blp_sc = tpl
        .schemas_by_name
        .get("PaintDotNet.BitmapLayer+BitmapLayerProperties")
        .ok_or_else(|| anyhow::anyhow!("Template missing BitmapLayerProperties schema"))?;
    let lp_sc = tpl
        .schemas_by_name
        .get("PaintDotNet.Layer+LayerProperties")
        .ok_or_else(|| anyhow::anyhow!("Template missing LayerProperties schema"))?;
    let surf_sc = tpl
        .schemas_by_name
        .get("PaintDotNet.Surface")
        .ok_or_else(|| anyhow::anyhow!("Template missing Surface schema"))?;
    let mb_sc = tpl
        .schemas_by_name
        .get("PaintDotNet.MemoryBlock")
        .ok_or_else(|| anyhow::anyhow!("Template missing MemoryBlock schema"))?;
    let bm_enum_sc = tpl
        .schemas_by_name
        .get("PaintDotNet.LayerBlendMode")
        .cloned()
        .unwrap_or_else(|| ClassSchema {
            name: "PaintDotNet.LayerBlendMode".to_string(),
            member_names: vec!["value__".to_string()],
            binary_types: vec![0],
            add_info: vec![TypeAddInfo::Primitive(8)],
            lib_id: tpl.blend_op_lib_id,
        });

    let stride = (width as i64) * 4;
    let total_bytes = (width as i64) * (height as i64) * 4;

    for (idx, (layer, ids)) in layers.iter().zip(layer_ids.iter()).enumerate() {
        // BitmapLayer
        st.write_class_header(ids.layer, bl_sc, false);
        for i in 0..bl_sc.member_names.len() {
            let mn = &bl_sc.member_names[i];
            let bt = bl_sc.binary_types[i];
            let pt = match bl_sc.add_info[i] {
                TypeAddInfo::Primitive(p) => p,
                _ => 0,
            };
            if mn == "properties" || mn == "BitmapLayer+properties" {
                st.write_ref(ids.bmp_props);
            } else if mn == "surface" {
                st.write_ref(ids.surface);
            } else if mn == "Layer+width" || mn == "width" {
                write_primitive(&mut st.buf, pt, Some(&NrbfValue::Int32(width as i32)));
            } else if mn == "Layer+height" || mn == "height" {
                write_primitive(&mut st.buf, pt, Some(&NrbfValue::Int32(height as i32)));
            } else if mn == "Layer+properties" {
                st.write_ref(ids.base_props);
            } else if bt == 0 {
                write_primitive(&mut st.buf, pt, None);
            } else {
                st.buf.push(0x0A);
            }
        }

        // BitmapLayerProperties
        let mode_enum = layer.blend_mode.as_i32();
        st.write_class_header(ids.bmp_props, blp_sc, false);
        let mut needs_blend_op = false;
        for i in 0..blp_sc.member_names.len() {
            let mn = &blp_sc.member_names[i];
            let bt = blp_sc.binary_types[i];
            let pt = match blp_sc.add_info[i] {
                TypeAddInfo::Primitive(p) => p,
                _ => 0,
            };
            let mlow = mn.to_ascii_lowercase();
            if mlow.contains("blendop") {
                st.write_ref(ids.blend_op);
                needs_blend_op = true;
            } else if mlow.contains("blendmode") {
                if bt == 0 {
                    write_primitive(&mut st.buf, pt, Some(&NrbfValue::Int32(mode_enum)));
                } else {
                    let inline_id = st.alloc_inline_id();
                    st.write_class_header(inline_id, &bm_enum_sc, true);
                    st.buf.extend_from_slice(&mode_enum.to_le_bytes());
                }
            } else if bt == 0 {
                write_primitive(&mut st.buf, pt, None);
            } else {
                st.buf.push(0x0A);
            }
        }

        if needs_blend_op {
            let blend_cls = format!(
                "PaintDotNet.UserBlendOps+{}BlendOp",
                layer.blend_mode.as_str()
            );
            let bop_sc = ClassSchema {
                name: blend_cls,
                member_names: Vec::new(),
                binary_types: Vec::new(),
                add_info: Vec::new(),
                lib_id: tpl.blend_op_lib_id,
            };
            st.write_class_header(ids.blend_op, &bop_sc, false);
        }

        // Layer+LayerProperties
        let mut layer_scope = HashMap::new();
        st.write_class_header(ids.base_props, lp_sc, false);
        for i in 0..lp_sc.member_names.len() {
            let mn = &lp_sc.member_names[i];
            let bt = lp_sc.binary_types[i];
            let pt = match lp_sc.add_info[i] {
                TypeAddInfo::Primitive(p) => p,
                _ => 0,
            };
            if mn == "name" {
                st.buf.push(0x06);
                st.buf.extend_from_slice(&ids.name_str.to_le_bytes());
                let display = if layer.name.is_empty() {
                    format!("Layer {idx}")
                } else {
                    layer.name.clone()
                };
                write_lpstr(&mut st.buf, &display);
            } else if mn == "visible" {
                write_primitive(&mut st.buf, pt, Some(&NrbfValue::Bool(layer.visible)));
            } else if mn == "isBackground" {
                write_primitive(&mut st.buf, pt, Some(&NrbfValue::Bool(layer.is_background)));
            } else if mn == "opacity" {
                write_primitive(&mut st.buf, pt, Some(&NrbfValue::Byte(layer.opacity)));
            } else if bt == 0 {
                let fallback = tpl.layer_props_template.as_ref().and_then(|lp| lp.get(mn));
                write_primitive(&mut st.buf, pt, fallback);
            } else {
                let fallback = tpl.layer_props_template.as_ref().and_then(|lp| lp.get(mn));
                st.write_cloned_member(fallback, &mut layer_scope);
            }
        }
        st.drain_clone_queue(&mut layer_scope);

        // Surface
        st.write_class_header(ids.surface, surf_sc, false);
        for i in 0..surf_sc.member_names.len() {
            let mn = &surf_sc.member_names[i];
            let bt = surf_sc.binary_types[i];
            let pt = match surf_sc.add_info[i] {
                TypeAddInfo::Primitive(p) => p,
                _ => 0,
            };
            if mn == "width" {
                write_primitive(&mut st.buf, pt, Some(&NrbfValue::Int32(width as i32)));
            } else if mn == "height" {
                write_primitive(&mut st.buf, pt, Some(&NrbfValue::Int32(height as i32)));
            } else if mn == "stride" {
                write_primitive(&mut st.buf, pt, Some(&NrbfValue::Int32(stride as i32)));
            } else if mn == "scan0" {
                st.write_ref(ids.memblock);
            } else if bt == 0 {
                write_primitive(&mut st.buf, pt, None);
            } else {
                st.buf.push(0x0A);
            }
        }

        // MemoryBlock
        st.write_class_header(ids.memblock, mb_sc, false);
        for i in 0..mb_sc.member_names.len() {
            let mn = &mb_sc.member_names[i];
            let bt = mb_sc.binary_types[i];
            let pt = match mb_sc.add_info[i] {
                TypeAddInfo::Primitive(p) => p,
                _ => 0,
            };
            if mn == "length64" || mn == "length" {
                write_primitive(&mut st.buf, pt, Some(&NrbfValue::Int64(total_bytes)));
            } else if mn == "hasParent" {
                write_primitive(&mut st.buf, pt, Some(&NrbfValue::Bool(false)));
            } else if mn == "deferred" {
                write_primitive(&mut st.buf, pt, Some(&NrbfValue::Bool(true)));
            } else if bt == 0 {
                write_primitive(&mut st.buf, pt, None);
            } else {
                st.buf.push(0x0A);
            }
        }
    }

    // 0x0B MessageEnd
    st.buf.push(0x0B);
    Ok(st.buf)
}
